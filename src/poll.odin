package whatsapp

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/hash"
import "core:crypto/hkdf"
import "core:unicode/utf8"

// A poll lets a recipient answer by tapping options instead of typing a reply.
// WhatsApp clients show at most 12 options and require at least 2.
MAX_POLL_OPTIONS :: 12
MIN_POLL_OPTIONS :: 2
MAX_POLL_NAME_SIZE :: 1024
MAX_POLL_OPTION_SIZE :: 512
POLL_SECRET_SIZE :: 32
POLL_OPTION_HASH_SIZE :: 32
POLL_VOTE_IV_SIZE :: 12
POLL_VOTE_TAG_SIZE :: 16
MAX_POLL_VOTE_PLAINTEXT_SIZE :: MAX_POLL_OPTIONS * (POLL_OPTION_HASH_SIZE + 2)
MAX_POLL_ID_SIZE :: 128
MAX_POLL_JID_SIZE :: MAX_BARE_JID_SIZE

// Message field numbers from WAProto.
POLL_FIELD_CONTEXT_INFO :: 35
POLL_FIELD_CREATION :: 49
POLL_FIELD_UPDATE :: 50

Poll_Error_Kind :: enum {
	None,
	Invalid_Poll,
	Not_A_Poll_Vote,
	Invalid_Protobuf,
	Duplicate_Field,
	Invalid_UTF8,
	Message_Oversized,
	Nesting_Limit,
	Destination_Undersized,
	Overlapping_Buffers,
	Entropy_Unavailable,
	Invalid_Vote,
	Wrong_Poll,
	Authentication_Failed,
}

Poll_Error :: struct {
	kind:     Poll_Error_Kind,
	protobuf: Protobuf_Error,
}

// selectable_count 1 is a single-choice poll. 0 lets the recipient pick any
// number of options. With has_context the poll is shown as a reply to the
// quoted message. Strings and slices borrow the caller's memory.
Poll_Message :: struct {
	name:             string,
	options:          []string,
	selectable_count: u32,
	secret:           [POLL_SECRET_SIZE]u8,
	context_info:     Message_Context,
	has_context:      bool,
}

// An option index set. An empty set means the voter withdrew every vote.
Poll_Choices :: bit_set[0 ..< MAX_POLL_OPTIONS;u16]

// All slices borrow the decoded protobuf. key.id names the poll being answered.
Poll_Vote :: struct {
	key:                     Message_Key,
	payload, iv:             []u8,
	sender_timestamp_ms:     i64,
	has_sender_timestamp_ms: bool,
}

poll_message_validate :: proc(poll: Poll_Message) -> Poll_Error {
	if poll.name == "" || len(poll.name) > MAX_POLL_NAME_SIZE {
		return {kind = .Invalid_Poll}
	}

	if !utf8.valid_string(poll.name) {
		return {kind = .Invalid_UTF8}
	}

	if len(poll.options) < MIN_POLL_OPTIONS || len(poll.options) > MAX_POLL_OPTIONS {
		return {kind = .Invalid_Poll}
	}

	if poll.selectable_count > cast(u32)len(poll.options) {
		return {kind = .Invalid_Poll}
	}

	for option, i in poll.options {
		if option == "" || len(option) > MAX_POLL_OPTION_SIZE {
			return {kind = .Invalid_Poll}
		}

		if !utf8.valid_string(option) {
			return {kind = .Invalid_UTF8}
		}

		// Votes carry option hashes, so equal names would be indistinguishable.
		for earlier in poll.options[:i] {
			if earlier == option {
				return {kind = .Invalid_Poll}
			}
		}
	}

	return {}
}

// Fills the 32-byte message secret that later decrypts every vote on the poll.
poll_secret_generate :: proc() -> (secret: [POLL_SECRET_SIZE]u8, err: Poll_Error) {
	when !crypto.HAS_RAND_BYTES {
		return {}, {kind = .Entropy_Unavailable}
	}

	crypto.rand_bytes(secret[:])
	return secret, {}
}

// Encodes a Message with pollCreationMessage and the messageSecret in
// messageContextInfo. The caller keeps poll.secret to decrypt the votes.
poll_message_encode :: proc(dst: []u8, poll: Poll_Message) -> (int, Poll_Error) {
	if e := poll_message_validate(poll); e.kind != .None {
		return 0, e
	}

	measure := Protobuf_Writer {
		target  = dst,
		measure = true,
	}

	poll_message_emit(&measure, poll)
	if measure.err != .None {
		return 0, poll_error_from_protobuf_writer(&measure)
	}

	if len(dst) < measure.at {
		return measure.at, {kind = .Destination_Undersized}
	}

	writer := Protobuf_Writer {
		dst    = dst,
		target = dst,
	}

	poll_message_emit(&writer, poll)

	return writer.at, poll_error_from_protobuf_writer(&writer)
}

poll_message_emit :: proc(writer: ^Protobuf_Writer, poll: Poll_Message) {
	secret := poll.secret
	defer crypto.zero_explicit(&secret, size_of(secret))

	protobuf_write_header(writer, POLL_FIELD_CONTEXT_INFO, message_field_size(3, len(secret)))
	protobuf_write_bytes(writer, 3, secret[:])

	measure := Protobuf_Writer {
		target  = writer.target,
		measure = true,
	}

	poll_creation_emit(&measure, poll)
	if measure.err != .None {
		writer.err, writer.protobuf = measure.err, measure.protobuf
		return
	}

	protobuf_write_header(writer, POLL_FIELD_CREATION, measure.at)
	poll_creation_emit(writer, poll)
}

poll_creation_emit :: proc(writer: ^Protobuf_Writer, poll: Poll_Message) {
	protobuf_write_string(writer, 2, poll.name)

	for option in poll.options {
		protobuf_write_header(writer, 3, message_field_size(1, len(option)))
		protobuf_write_string(writer, 1, option)
	}

	protobuf_write_uint(writer, 4, cast(u64)poll.selectable_count)

	if !poll.has_context {
		return
	}

	measure := Protobuf_Writer {
		target  = writer.target,
		measure = true,
	}

	poll_context_emit(&measure, poll.context_info)
	if measure.err != .None {
		writer.err, writer.protobuf = measure.err, measure.protobuf
		return
	}

	protobuf_write_header(writer, 5, measure.at)
	poll_context_emit(writer, poll.context_info)
}

poll_context_emit :: proc(writer: ^Protobuf_Writer, c: Message_Context) {
	if c.has_stanza_id {
		protobuf_write_string(writer, 1, c.stanza_id)
	}

	if c.has_participant {
		protobuf_write_string(writer, 2, c.participant)
	}

	if c.has_quoted_message {
		// A quote that does not parse would stop recipients' apps from
		// showing the whole message.
		if e := media_validate_protobuf(c.quoted_message); e.kind != .None {
			writer.err = e.kind == .Message_Oversized ? .Oversized : .Invalid_Protobuf
			writer.protobuf = e.protobuf
			return
		}

		protobuf_write_bytes(writer, 3, c.quoted_message)
	}

	if c.has_remote_jid {
		protobuf_write_string(writer, 4, c.remote_jid)
	}
}

poll_error_from_protobuf_writer :: proc(writer: ^Protobuf_Writer) -> Poll_Error {
	switch writer.err {
	case .None:
		return {}

	case .Oversized:
		return {kind = .Message_Oversized}

	case .Overlapping_Buffers:
		return {kind = .Overlapping_Buffers}

	case .Invalid_UTF8:
		return {kind = .Invalid_UTF8}

	case .Invalid_Metadata:
		return {kind = .Invalid_Poll}

	case .Invalid_Protobuf:
		return {kind = .Invalid_Protobuf, protobuf = writer.protobuf}
	}

	return {kind = .Invalid_Protobuf}
}

// Returns the stanza meta polltype for a poll payload: "creation" or "vote".
// Other payloads, including malformed ones, return "".
message_poll_type :: proc(protobuf: []u8) -> string {
	return message_poll_type_inner(protobuf, 0)
}

message_poll_type_inner :: proc(src: []u8, depth: int) -> string {
	if depth > MAX_MESSAGE_NESTING {
		return ""
	}

	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return ""
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case POLL_FIELD_CREATION, 60, 64, 111, 119:
			return "creation"

		case POLL_FIELD_UPDATE:
			return "vote"

		case 37, 40, 53, 55, 59:
			inner, found := poll_wrapped_message(field.data)
			if !found {
				return ""
			}

			return message_poll_type_inner(inner, depth + 1)
		}
	}

	return ""
}

// FutureProofMessage wrappers keep the real Message in field 1.
poll_wrapped_message :: proc(src: []u8) -> ([]u8, bool) {
	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return nil, false
		}

		if field.number == 1 && field.wire_type == 2 {
			return field.data, true
		}
	}

	return nil, false
}

// Finds the pollUpdateMessage in a received Message. Payloads that are not
// votes return Not_A_Poll_Vote, so callers can try this on every message.
poll_vote_decode :: proc(src: []u8) -> (vote: Poll_Vote, err: Poll_Error) {
	if len(src) > MAX_PROTOBUF_MESSAGE_SIZE {
		return {}, {kind = .Message_Oversized}
	}

	update, found, extract_error := poll_update_extract(src, 0)
	if extract_error.kind != .None {
		return {}, extract_error
	}

	if !found {
		return {}, {kind = .Not_A_Poll_Vote}
	}

	at := 0
	seen: u8
	has_vote := false

	for at < len(update) {
		field, protobuf_error := protobuf_field_read(update, &at)
		if protobuf_error != .None {
			return {}, {kind = .Invalid_Protobuf, protobuf = protobuf_error}
		}

		if field.number != 1 && field.number != 2 && field.number != 4 {
			continue
		}

		bit := cast(u8)1 << field.number

		if seen & bit != 0 {
			return {}, {kind = .Duplicate_Field}
		}

		seen |= bit

		switch field.number {
		case 1:
			if field.wire_type != 2 {
				return {}, {kind = .Invalid_Protobuf}
			}

			key, key_error := decode_reaction_target_message_key(field.data)
			if key_error.kind != .None {
				return {}, poll_error_from_media(key_error)
			}

			vote.key = key

		case 2:
			if field.wire_type != 2 {
				return {}, {kind = .Invalid_Protobuf}
			}

			if e := poll_enc_value_decode(&vote, field.data); e.kind != .None {
				return {}, e
			}

			has_vote = true

		case 4:
			if field.wire_type != 0 {
				return {}, {kind = .Invalid_Protobuf}
			}

			vote.sender_timestamp_ms, vote.has_sender_timestamp_ms = cast(i64)field.value, true
		}
	}

	// poll_vote_decrypt checks the IV and payload sizes, so a malformed vote
	// on another poll is skipped by ID first.
	if !vote.key.has_id || !stanza_id_valid(vote.key.id) || !has_vote {
		return {}, {kind = .Invalid_Vote}
	}

	return vote, {}
}

poll_update_extract :: proc(src: []u8, depth: int) -> ([]u8, bool, Poll_Error) {
	if depth > MAX_MESSAGE_NESTING {
		return nil, false, {kind = .Nesting_Limit}
	}

	at := 0
	update: []u8
	found := false

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return nil, false, {kind = .Invalid_Protobuf, protobuf = e}
		}

		switch field.number {
		case POLL_FIELD_UPDATE:
			if field.wire_type != 2 {
				return nil, false, {kind = .Invalid_Protobuf}
			}

			if found {
				return nil, false, {kind = .Duplicate_Field}
			}

			update, found = field.data, true

		case 37, 40, 53, 55, 59:
			if field.wire_type != 2 {
				return nil, false, {kind = .Invalid_Protobuf}
			}

			inner, wrapped := poll_wrapped_message(field.data)
			if !wrapped {
				continue
			}

			nested, nested_found, nested_error := poll_update_extract(inner, depth + 1)
			if nested_error.kind != .None {
				return nil, false, nested_error
			}

			if nested_found {
				if found {
					return nil, false, {kind = .Duplicate_Field}
				}

				update, found = nested, true
			}
		}
	}

	return update, found, {}
}

poll_enc_value_decode :: proc(vote: ^Poll_Vote, src: []u8) -> Poll_Error {
	at := 0
	seen: u8

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.number != 1 && field.number != 2 {
			continue
		}

		if field.wire_type != 2 {
			return {kind = .Invalid_Protobuf}
		}

		bit := cast(u8)1 << field.number

		if seen & bit != 0 {
			return {kind = .Duplicate_Field}
		}

		seen |= bit

		if field.number == 1 {
			vote.payload = field.data
		} else {
			vote.iv = field.data
		}
	}

	return {}
}

poll_error_from_media :: proc(err: Media_Error) -> Poll_Error {
	#partial switch err.kind {
	case .Duplicate_Field:
		return {kind = .Duplicate_Field}

	case .Invalid_UTF8:
		return {kind = .Invalid_UTF8}
	}

	return {kind = .Invalid_Protobuf, protobuf = err.protobuf}
}

// SHA-256 of the option name, which is how a vote names its choices.
poll_option_hash :: proc(option: string) -> (digest: [POLL_OPTION_HASH_SIZE]u8) {
	hash.hash_bytes_to_buffer(.SHA256, transmute([]u8)option, digest[:])
	return digest
}

// Both JIDs are bare user JIDs as each side addressed the chat: the poll's
// sender and the voter. Returns Authentication_Failed when they do not match
// the ones the voter's client used.
poll_vote_decrypt :: proc(
	vote: Poll_Vote,
	poll: Poll_Message,
	poll_id, creator, voter: string,
) -> (
	Poll_Choices,
	Poll_Error,
) {
	if vote.key.id != poll_id {
		return {}, {kind = .Wrong_Poll}
	}

	if poll_id == "" ||
	   len(poll_id) > MAX_POLL_ID_SIZE ||
	   creator == "" ||
	   len(creator) > MAX_POLL_JID_SIZE ||
	   voter == "" ||
	   len(voter) > MAX_POLL_JID_SIZE {
		return {}, {kind = .Invalid_Vote}
	}

	if len(vote.iv) != POLL_VOTE_IV_SIZE ||
	   len(vote.payload) < POLL_VOTE_TAG_SIZE ||
	   len(vote.payload) > MAX_POLL_VOTE_PLAINTEXT_SIZE + POLL_VOTE_TAG_SIZE {
		return {}, {kind = .Invalid_Vote}
	}

	info: [MAX_POLL_ID_SIZE + 2 * MAX_POLL_JID_SIZE + 16]u8
	info_size := copy(info[:], poll_id)
	info_size += copy(info[info_size:], creator)
	info_size += copy(info[info_size:], voter)
	info_size += copy(info[info_size:], "Poll Vote")

	aad: [MAX_POLL_ID_SIZE + 1 + MAX_POLL_JID_SIZE]u8
	aad_size := copy(aad[:], poll_id)
	aad[aad_size] = 0
	aad_size += 1
	aad_size += copy(aad[aad_size:], voter)

	secret := poll.secret
	defer crypto.zero_explicit(&secret, size_of(secret))

	salt: [32]u8
	key: [32]u8
	defer crypto.zero_explicit(&key, size_of(key))

	hkdf.extract_and_expand(.SHA256, salt[:], secret[:], info[:info_size], key[:])

	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, key[:])
	defer crypto.zero_explicit(&ctx, size_of(ctx))

	n := len(vote.payload) - POLL_VOTE_TAG_SIZE
	plaintext: [MAX_POLL_VOTE_PLAINTEXT_SIZE]u8
	defer crypto.zero_explicit(&plaintext, size_of(plaintext))

	if !aes.open_gcm(
		&ctx,
		plaintext[:n],
		vote.iv,
		aad[:aad_size],
		vote.payload[:n],
		vote.payload[n:],
	) {
		return {}, {kind = .Authentication_Failed}
	}

	return poll_vote_choices(plaintext[:n], poll.options)
}

// Maps the PollVoteMessage option hashes back to option indices.
poll_vote_choices :: proc(src: []u8, options: []string) -> (Poll_Choices, Poll_Error) {
	if len(options) > MAX_POLL_OPTIONS {
		return {}, {kind = .Invalid_Poll}
	}

	hashes: [MAX_POLL_OPTIONS][POLL_OPTION_HASH_SIZE]u8
	for option, i in options {
		hashes[i] = poll_option_hash(option)
	}

	choices: Poll_Choices
	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return {}, {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.number != 1 {
			continue
		}

		if field.wire_type != 2 || len(field.data) != POLL_OPTION_HASH_SIZE {
			return {}, {kind = .Invalid_Vote}
		}

		matched := false
		for i in 0 ..< len(options) {
			if bytes.equal(field.data, hashes[i][:]) {
				choices += {i}

				matched = true
				break
			}
		}

		// A vote for an option this poll never offered is not a valid answer.
		if !matched {
			return {}, {kind = .Invalid_Vote}
		}
	}

	return choices, {}
}

// Sends a poll to a group JID or to one user device JID. With quote the poll
// is a reply to that received message, which may come from another chat:
// answering a group command in a private chat quotes the group message.
// Keep the returned ID, secret and options: votes cannot be read without
// all three. The ID is owned by the caller. A message_id that is still
// pending is refused, because a resend would carry a different secret.
socket_send_poll :: proc(
	socket: ^Socket,
	chat, name: string,
	options: []string,
	selectable_count: u32 = 1,
	quote: ^Socket_Message = nil,
	message_id: string = "",
) -> (
	id: string,
	secret: [POLL_SECRET_SIZE]u8,
	err: Socket_Error,
) {
	poll := Poll_Message {
		name             = name,
		options          = options,
		selectable_count = selectable_count,
	}

	participant, quoted_chat: [MAX_BARE_JID_SIZE]u8
	if quote != nil {
		poll.context_info, poll.has_context = message_quote_context(
			participant[:],
			quoted_chat[:],
			quote,
		)
		if !poll.has_context {
			return "", {}, {kind = .Invalid_Config}
		}
	}

	if e := poll_message_validate(poll); e.kind != .None {
		return "", {}, {kind = .Invalid_Config, poll = e}
	}

	// Each send makes a new secret, so a poll sent again under a pending ID
	// would replace the one recipients may already hold, and their votes
	// would no longer decrypt.
	if message_id != "" && socket != nil && socket.store != nil {
		if _, pending := state_store_get(socket.store, .Outbound_Message, message_id); pending {
			return "", {}, {kind = .Invalid_Config}
		}
	}

	generated, entropy := poll_secret_generate()
	if entropy.kind != .None {
		return "", {}, {kind = .Poll_Message_Failed, poll = entropy}
	}

	poll.secret = generated
	defer crypto.zero_explicit(&poll.secret, size_of(poll.secret))

	required, measured := poll_message_encode(nil, poll)
	if measured.kind != .Destination_Undersized {
		return "", {}, {kind = .Poll_Message_Failed, poll = measured}
	}

	buffer, allocation := make([]u8, required)
	if allocation != nil {
		return "", {}, {kind = .Allocation_Failed, allocation = allocation}
	}
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	n, encode_error := poll_message_encode(buffer, poll)
	if encode_error.kind != .None {
		return "", {}, {kind = .Poll_Message_Failed, poll = encode_error}
	}

	if group_jid_valid(chat) {
		id, err = socket_send_group(socket, chat, buffer[:n], message_id = message_id)
	} else {
		id, err = socket_send_private(socket, chat, buffer[:n], message_id)
	}

	if id == "" {
		return "", {}, err
	}

	return id, generated, err
}

// Reads a vote on a poll this account sent. accepted is false, without an
// error, when the message is not a vote, answers another poll, or comes from
// someone other than respondent. An empty respondent accepts every voter.
// Each vote replaces the voter's earlier one; an empty set withdraws it.
// The account's phone-number and LID identities are both tried, since a
// chat may address either.
socket_poll_vote_read :: proc(
	socket: ^Socket,
	message: ^Socket_Message,
	poll: Poll_Message,
	poll_id: string,
	respondent: string = "",
) -> (
	choices: Poll_Choices,
	accepted: bool,
	err: Socket_Error,
) {
	if socket == nil || socket.auth == nil || socket.store == nil || message == nil {
		return {}, false, {kind = .Invalid_State}
	}

	vote, decode_error := poll_vote_decode(message.protobuf)
	if decode_error.kind == .Not_A_Poll_Vote {
		return {}, false, {}
	}

	if decode_error.kind != .None {
		return {}, false, {kind = .Poll_Message_Failed, poll = decode_error}
	}

	if vote.key.id != poll_id {
		return {}, false, {}
	}

	if respondent != "" && !socket_same_user(socket, message.participant, respondent) {
		return {}, false, {}
	}

	creators: [2][MAX_BARE_JID_SIZE]u8
	creator_names: [2]string
	creator_count := 0

	account := &socket.auth.account
	own := cast(string)account.jid[:account.jid_size]
	if bare, ok := jid_bare(creators[0][:], own); ok {
		creator_names[creator_count] = bare
		creator_count += 1
	}

	if lid, found := state_store_get(socket.store, .LID_Mapping, "self"); found {
		if bare, ok := jid_bare(creators[creator_count][:], cast(string)lid); ok {
			creator_names[creator_count] = bare
			creator_count += 1
		}
	}

	voters: [2][MAX_BARE_JID_SIZE]u8
	voter_names: [2]string
	voter_count := 0

	if bare, ok := jid_bare(voters[0][:], message.participant); ok {
		voter_names[0] = bare
		voter_count = 1

		if alias, have := jid_alias_store(socket.store, voters[1][:], bare); have {
			voter_names[1] = alias
			voter_count = 2
		}
	}

	if creator_count == 0 || voter_count == 0 {
		return {}, false, {kind = .Invalid_State}
	}

	for voter in voter_names[:voter_count] {
		for creator in creator_names[:creator_count] {
			result, e := poll_vote_decrypt(vote, poll, poll_id, creator, voter)
			if e.kind == .None {
				return result, true, {}
			}

			if e.kind != .Authentication_Failed {
				return {}, false, {kind = .Poll_Message_Failed, poll = e}
			}
		}
	}

	return {}, false, {kind = .Poll_Message_Failed, poll = {kind = .Authentication_Failed}}
}
