package whatsapp

import "core:bytes"
import "core:crypto"
import "core:encoding/endian"
import "core:fmt"
import "core:slice"
import "core:strings"
import "core:time"
import "core:unicode/utf8"

Socket_Group_Summary :: struct {
	jid, subject: string,
}

socket_group_summaries_destroy :: proc(groups: ^[dynamic]Socket_Group_Summary) {
	if groups == nil {
		return
	}

	for group in groups^ {
		delete(group.jid)
		delete(group.subject)
	}

	delete(groups^)
	groups^ = {}
}

// Sends the participating-groups IQ. The returned
// summaries own their strings and remain valid after the response is freed.
socket_groups_participating :: proc(
	socket: ^Socket,
) -> (
	[dynamic]Socket_Group_Summary,
	Socket_Error,
) {
	if socket == nil {
		return {}, {kind = .Invalid_Config}
	}

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	doc, query_error := socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"type", "get"},
				{"xmlns", "w:g2"},
				{"to", "@g.us"},
				{"id", id},
			},
			content = []Binary_Node {
				{
					tag = "participating",
					content = []Binary_Node{{tag = "participants"}, {tag = "description"}},
				},
			},
		},
	)
	if query_error.kind != .None {
		return {}, query_error
	}
	defer binary_document_destroy(&doc)

	return socket_groups_decode(doc.root, id)
}

socket_groups_decode :: proc(
	root: Binary_Node,
	request_id: string,
) -> (
	[dynamic]Socket_Group_Summary,
	Socket_Error,
) {
	children, children_error := socket_groups_children_decode(root, request_id)
	if children_error.kind != .None {
		return {}, children_error
	}

	groups: [dynamic]Socket_Group_Summary
	groups.allocator = context.allocator
	seen := make(map[string]bool)
	defer delete(seen)

	success := false
	defer if !success {
		socket_group_summaries_destroy(&groups)
	}

	for child in children {
		if child.tag != "group" {
			continue
		}

		if len(groups) >= 10000 {
			return {}, {kind = .Protocol_Error}
		}

		group_id, present := node_attr(child, "id")
		subject, _ := node_attr(child, "subject")

		if !present || !utf8.valid_string(group_id) || !utf8.valid_string(subject) {
			return {}, {kind = .Protocol_Error}
		}

		suffix := "" if strings.contains(group_id, "@") else "@g.us"
		jid, allocation := strings.concatenate({group_id, suffix})
		if allocation != nil {
			return {}, {kind = .Allocation_Failed, allocation = allocation}
		}

		if !group_jid_valid(jid) {
			delete(jid)
			return {}, {kind = .Protocol_Error}
		}

		if jid in seen {
			delete(jid)
			return {}, {kind = .Protocol_Error}
		}

		subject_copy, subject_error := strings.clone(subject)
		if subject_error != nil {
			delete(jid)
			return {}, {kind = .Allocation_Failed, allocation = subject_error}
		}

		if _, err := append(&groups, {jid = jid, subject = subject_copy}); err != nil {
			delete(jid)
			delete(subject_copy)
			return {}, {kind = .Allocation_Failed, allocation = err}
		}

		if _, err := map_insert(&seen, jid, true); err != nil {
			return {}, {kind = .Allocation_Failed, allocation = err}
		}
	}

	success = true

	return groups, {}
}

socket_groups_children_decode :: proc(
	root: Binary_Node,
	request_id: string,
) -> (
	[]Binary_Node,
	Socket_Error,
) {
	id, _ := node_attr(root, "id")
	kind, _ := node_attr(root, "type")

	if root.tag != "iq" || id != request_id || kind != "result" {
		return nil, {kind = .Protocol_Error}
	}

	container, found := pairing_node_child(root, "groups")
	if !found {
		return nil, {kind = .Protocol_Error}
	}

	children, ok := container.content.([]Binary_Node)

	if !ok && container.content != nil {
		return nil, {kind = .Protocol_Error}
	}

	return children, {}
}

Socket_Group :: struct {
	metadata:     Group_Metadata,
	document:     Binary_Document,
	participants: []Group_Participant,
	jid:          string,
}

socket_group_destroy :: proc(group: ^Socket_Group) {
	if group == nil {
		return
	}

	binary_document_destroy(&group.document)
	delete(group.participants)
	delete(group.jid)
	group^ = {}
}

socket_group_metadata :: proc(socket: ^Socket, jid: string) -> (Socket_Group, Socket_Error) {
	result: Socket_Group

	if !group_jid_valid(jid) {
		return {}, {kind = .Invalid_Config}
	}

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	doc, query_err := socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"type", "get"},
				{"xmlns", "w:g2"},
				{"to", jid},
				{"id", id},
			},
			content = []Binary_Node {
				{tag = "query", attrs = []Binary_Node_Attribute{{"request", "interactive"}}},
			},
		},
	)
	if query_err.kind != .None {
		return {}, query_err
	}

	result.document = doc
	success := false
	defer if !success {
		socket_group_destroy(&result)
	}

	if metadata_error := socket_group_metadata_decode(&result, doc, jid, id);
	   metadata_error.kind != .None {
		return {}, metadata_error
	}

	metadata := result.metadata

	if e := socket_record_group_lid_mappings(socket, metadata); e.kind != .None {
		return {}, e
	}

	success = true

	return result, {}
}

socket_group_metadata_decode :: proc(
	result: ^Socket_Group,
	doc: Binary_Document,
	jid, id: string,
) -> Socket_Error {
	owned_jid, allocation := strings.clone(jid)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	result.jid = owned_jid
	_, measured := group_metadata_decode(doc.root, result.jid, id, nil)

	if measured.kind != .None && measured.kind != .Destination_Undersized {
		return {kind = .Protocol_Error}
	}

	result.participants, allocation = make([]Group_Participant, measured.required_participants)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	metadata, decoded := group_metadata_decode(doc.root, result.jid, id, result.participants)

	if decoded.kind != .None {
		return {kind = .Protocol_Error}
	}

	result.metadata = metadata

	return {}
}

socket_send_text :: proc(
	socket: ^Socket,
	group, text: string,
	quote: ^Socket_Message = nil,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	message := Text_Message {
		kind = .Conversation,
		text = text,
	}

	if quote != nil {
		if quote.group != group {
			return "", {kind = .Invalid_Config}
		}

		message.kind, message.has_context = .Extended_Text, true
		message.context_info = {
			stanza_id          = quote.id,
			participant        = quote.participant,
			remote_jid         = group,
			quoted_message     = quote.protobuf,
			has_stanza_id      = true,
			has_participant    = true,
			has_remote_jid     = true,
			has_quoted_message = true,
		}
	}

	buffer := make(
		[]u8,
		min(
			MAX_SIGNAL_PLAINTEXT_SIZE,
			len(text) + 1024 + (quote == nil ? 0 : len(quote.protobuf)),
		),
	)
	defer delete(buffer)

	n, err := text_message_encode(buffer, message)
	if err != .None {
		return "", {kind = .Message_Failed, message = err}
	}

	return socket_send_group(socket, group, buffer[:n], message_id = message_id)
}

// One device JID supplied by the caller. Group fanout discovers devices with
// its usync query; this send does not issue one. The stanza copies the private
// inbound attributes: id, type text, and an enc child. Outbound destination is
// to. category is omitted, so this is not a peer control message.
socket_send_private_text :: proc(
	socket: ^Socket,
	jid, text: string,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	if group_jid_valid(jid) || !device_user_jid_valid(jid, true) {
		return "", {kind = .Invalid_Config}
	}

	if text == "" ||
	   len(text) > MAX_SIGNAL_PLAINTEXT_SIZE ||
	   (message_id != "" && !socket_inbox_id_valid(message_id)) {
		return "", {kind = .Invalid_Config}
	}

	if socket == nil ||
	   socket.phase != .Online ||
	   socket.store == nil ||
	   !socket.store.initialized ||
	   socket.prekeys == nil {
		return "", {kind = .Invalid_State}
	}

	message := Text_Message {
		kind = .Conversation,
		text = text,
	}

	buffer, buffer_allocation := make([]u8, min(MAX_SIGNAL_PLAINTEXT_SIZE, len(text) + 1024))
	if buffer_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = buffer_allocation}
	}
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	n, err := text_message_encode(buffer, message)
	if err != .None {
		return "", {kind = .Message_Failed, message = err}
	}

	return socket_send_private(socket, jid, buffer[:n], message_id)
}

// Sends an encoded Message to a private chat on the path that
// socket_send_private_text uses. A user JID without a device reaches every
// device of that person and this account's other devices, which show it as
// sent. A JID with a device reaches that device only. The payload's stanza
// type, poll meta and biz child follow message_stanza_extras. Returns an
// owned message ID.
socket_send_private :: proc(
	socket: ^Socket,
	jid: string,
	protobuf: []u8,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	if e := socket_private_send_validate(socket, jid, protobuf, message_id); e.kind != .None {
		return "", e
	}

	if jid_has_device(jid) {
		return socket_send_private_device(socket, jid, protobuf, message_id)
	}

	return socket_send_private_devices(socket, jid, protobuf, message_id)
}

socket_private_send_validate :: proc(
	socket: ^Socket,
	jid: string,
	protobuf: []u8,
	message_id: string,
) -> Socket_Error {
	if group_jid_valid(jid) || !device_user_jid_valid(jid, true) {
		return {kind = .Invalid_Config}
	}

	if len(protobuf) == 0 || (message_id != "" && !socket_inbox_id_valid(message_id)) {
		return {kind = .Invalid_Config}
	}

	if socket == nil ||
	   socket.phase != .Online ||
	   socket.store == nil ||
	   !socket.store.initialized ||
	   socket.prekeys == nil {
		return {kind = .Invalid_State}
	}

	// The copy for this account's other devices wraps the payload.
	if len(protobuf) + MAX_DEVICE_SENT_OVERHEAD > MAX_SIGNAL_PLAINTEXT_SIZE {
		return {kind = .Invalid_State}
	}

	return {}
}

// Reports a device suffix in a user JID, as "user:device@server".
jid_has_device :: proc(jid: string) -> bool {
	at := strings.index_byte(jid, '@')
	return at > 0 && strings.index_byte(jid[:at], ':') >= 0
}

// Sends to one device. stage_content keeps the payload for retries; a retry
// passes false so the original payload and chat stay recorded. extras_source
// is the payload whose stanza extras apply, when protobuf wraps it.
socket_send_private_device :: proc(
	socket: ^Socket,
	jid: string,
	protobuf: []u8,
	message_id: string = "",
	stage_content := true,
	extras_source: []u8 = nil,
	retry_count := 0,
	recipient := "",
) -> (
	string,
	Socket_Error,
) {
	if e := socket_private_send_validate(socket, jid, protobuf, message_id); e.kind != .None {
		return "", e
	}


	id: string
	if message_id != "" {
		cloned, allocation := strings.clone(message_id)
		if allocation != nil {
			return "", {kind = .Allocation_Failed, allocation = allocation}
		}

		id = cloned
	} else {
		id = generate_outbound_message_id()
	}

	success := false
	defer if !success {
		delete(id)
	}

	refused := make([dynamic]string)
	defer delete(refused)

	if e := socket_sessions_prefetch(socket, []string{jid}, &refused); e.kind != .None {
		return "", e
	}

	if len(refused) > 0 {
		return "", {kind = .Identity_Changed}
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	if clone_error := socket_store_clone(&candidate, socket.store); clone_error.kind != .None {
		return "", clone_error
	}

	staged := new(Socket)
	if staged == nil {
		return "", {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	session := new(Signal_Session)
	if session == nil {
		return "", {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer {
		signal_session_clear(session)
		free(session)
	}

	if session_error := socket_outgoing_session(socket, jid, session, &candidate);
	   session_error.kind != .None {
		return "", session_error
	}

	padded := pad_outbound_message(protobuf)
	defer {
		crypto.zero_explicit(raw_data(padded), len(padded))
		delete(padded)
	}

	_, required, measured := signal_session_encrypt(
		session,
		nil,
		padded,
		session.remote_identity_public,
	)
	if measured.kind != .Destination_Undersized {
		return "", {kind = .Signal_Failed, signal = measured}
	}

	cipher, cipher_allocation := make([]u8, required)
	if cipher_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = cipher_allocation}
	}
	defer {
		crypto.zero_explicit(raw_data(cipher), len(cipher))
		delete(cipher)
	}

	kind, written, encrypt_error := signal_session_encrypt(
		session,
		cipher,
		padded,
		session.remote_identity_public,
	)
	if encrypt_error.kind != .None {
		return "", {kind = .Signal_Failed, signal = encrypt_error}
	}

	extras := message_stanza_extras(extras_source if extras_source != nil else protobuf)
	enc_type := "pkmsg" if kind == .Prekey else "msg"
	// A resend answering a retry receipt names its attempt on the enc, as
	// whatsmeow and Baileys do.
	count_storage: [8]u8
	enc_attrs: [4]Binary_Node_Attribute
	enc_attrs[0], enc_attrs[1] = {"v", "2"}, {"type", enc_type}
	enc_count := 2
	if extras.reaction {
		enc_attrs[enc_count] = DECRYPT_FAIL_HIDE
		enc_count += 1
	}

	if retry_count > 0 {
		enc_attrs[enc_count] = {"count", fmt.bprintf(count_storage[:], "%d", retry_count)}
		enc_count += 1
	}

	children := [5]Binary_Node {
		{
			tag = "enc",
			attrs = enc_attrs[:enc_count],
			content = cipher[:written],
		},
		{},
		{},
		{},
		{},
	}

	count := 1
	identity: [MAX_PAIRING_IDENTITY_SIZE]u8
	if kind == .Prekey {
		if socket.auth == nil {
			return "", {kind = .Invalid_State}
		}

		account := &socket.auth.account
		identity_size, identity_error := pairing_signed_identity_encode(
			identity[:],
			{
				details = account.details[:account.details_size],
				account_signature_key = account.account_signature_key[:],
				account_signature = account.account_signature[:],
				device_signature = account.device_signature[:],
			},
			true,
		)
		if identity_error != .None {
			return "", {kind = .Protocol_Error}
		}

		children[1] = {
			tag = "device-identity",
			content = identity[:identity_size],
		}

		count = 2
	}

	extra_nodes: Stanza_Extra_Nodes
	count = stanza_extras_append(&extra_nodes, extras, children[:], count)
	contact := !socket_own_user(socket, jid)
	if contact {
		count = privacy_token_append(socket.store, jid, children[:], count)
	}

	// A one-to-one retry resend goes to the requesting device only.
	attrs: [5]Binary_Node_Attribute
	attrs[0], attrs[1], attrs[2] = {"id", id}, {"type", stanza_extras_type(extras)}, {"to", jid}
	attr_count := 3
	if retry_count > 0 {
		attrs[attr_count] = {"device_fanout", "false"}
		attr_count += 1
	}

	if recipient != "" {
		attrs[attr_count] = {"recipient", recipient}
		attr_count += 1
	}

	node := Binary_Node {
		tag = "message",
		attrs = attrs[:attr_count],
		content = children[:count],
	}

	size, node_measured := binary_node_encode(nil, node)
	if node_measured.kind != .Destination_Undersized {
		return "", {kind = .Binary_Failed, binary = node_measured}
	}

	wire, wire_allocation := make([]u8, size)
	if wire_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = wire_allocation}
	}
	defer delete(wire)

	_, encoded := binary_node_encode(wire, node)
	if encoded.kind != .None {
		return "", {kind = .Binary_Failed, binary = encoded}
	}

	if stage_error := socket_stage_session(staged, jid, session); stage_error.kind != .None {
		return "", stage_error
	}

	if stored := state_store_set(&candidate, .Outbound_Message, id, wire); stored.kind != .None {
		return "", {kind = .State_Failed, state = stored}
	}

	if stage_content {
		if e := socket_group_content_stage(staged, jid, "", id, protobuf); e.kind != .None {
			return "", e
		}
	}

	if commit_error := socket_store_commit(socket, &candidate); commit_error.kind != .None {
		return "", commit_error
	}

	success = true
	if write_error := socket_write(socket, wire); write_error.kind != .None {
		return id, write_error
	}

	if contact && stage_content {
		socket_privacy_token_after_send(socket, jid)
	}

	return id, {}
}

// DeviceSentMessage adds a field header, the destination JID and its header.
MAX_DEVICE_SENT_OVERHEAD :: 16 + MAX_BARE_JID_SIZE

// Wraps a payload as the copy this account's other devices receive:
// Message.deviceSentMessage (31) names the chat and holds the payload, and
// the payload's messageContextInfo (35) is repeated beside it, as whatsmeow
// sends it. The result is owned by the caller.
device_sent_message_encode :: proc(destination: string, message: []u8) -> ([]u8, Socket_Error) {
	context_info: []u8
	has_context := false
	at := 0

	for at < len(message) {
		field, e := protobuf_field_read(message, &at)
		if e != .None {
			return nil, {kind = .Protocol_Error}
		}

		if field.number == 35 && field.wire_type == 2 {
			context_info, has_context = field.data, true
		}
	}

	inner := message_field_size(1, len(destination)) + message_field_size(2, len(message))
	size := message_field_size(31, inner)
	if has_context {
		size += message_field_size(35, len(context_info))
	}

	dst, allocation := make([]u8, size)
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	writer := Protobuf_Writer {
		dst    = dst,
		target = dst,
	}

	protobuf_write_header(&writer, 31, inner)
	protobuf_write_string(&writer, 1, destination)
	protobuf_write_bytes(&writer, 2, message)
	if has_context {
		protobuf_write_bytes(&writer, 35, context_info)
	}

	if writer.err != .None || writer.at != size {
		delete(dst)
		return nil, {kind = .Protocol_Error}
	}

	return dst, {}
}

// Sends to every device of the chat's user and to this account's other
// devices. Those get the payload wrapped as a DeviceSentMessage so they show
// it as sent to the chat. Without any device known, the user's primary
// device is tried directly.
socket_send_private_devices :: proc(
	socket: ^Socket,
	jid: string,
	protobuf: []u8,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	chat_storage: [MAX_BARE_JID_SIZE]u8
	chat, chat_ok := jid_bare(chat_storage[:], jid)
	if !chat_ok {
		return "", {kind = .Invalid_Config}
	}

	chat = jid_legacy_domain_normalize(chat_storage[:], chat)

	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	lid_bytes, have_lid := state_store_get(socket.store, .LID_Mapping, "self")
	// Device queries can replace the store, so keep owned copies.
	lid, lid_allocation := strings.clone(cast(string)lid_bytes)
	if lid_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = lid_allocation}
	}
	defer delete(lid)

	// This account under the same kind of identity as the chat.
	own_storage: [MAX_BARE_JID_SIZE]u8
	own, own_ok := jid_bare(own_storage[:], me)
	if strings.has_suffix(chat, "@lid") {
		own, own_ok = jid_bare(own_storage[:], lid)
		own_ok = own_ok && have_lid
	}

	users := [2]string{chat, own}
	user_count := own_ok && own != chat ? 2 : 1
	devices := make([dynamic]string)
	defer {
		for device in devices {
			delete(device)
		}

		delete(devices)
	}

	if e := socket_group_devices_batch(socket, users[:user_count], &devices, me, lid, have_lid);
	   e.kind != .None {
		return "", e
	}

	peer_devices := make([dynamic]string)
	defer delete(peer_devices)

	own_devices := make([dynamic]string)
	defer delete(own_devices)

	for device in devices {
		canonical: [MAX_BARE_JID_SIZE + 16]u8
		bare_storage: [MAX_BARE_JID_SIZE]u8
		bare, ok := jid_bare(bare_storage[:], jid_hosted_canonical(canonical[:], device))
		if !ok {
			return "", {kind = .Protocol_Error}
		}

		if bare == chat {
			append(&peer_devices, device)
		} else {
			append(&own_devices, device)
		}
	}

	if len(peer_devices) == 0 {
		return socket_send_private_device(socket, chat, protobuf, message_id)
	}

	refused := make([dynamic]string)
	defer delete(refused)

	if e := socket_sessions_prefetch(socket, peer_devices[:], &refused); e.kind != .None {
		return "", e
	}

	if e := socket_sessions_prefetch(socket, own_devices[:], &refused); e.kind != .None {
		return "", e
	}

	// Strict mode can refuse some devices. With none of the contact's left,
	// the message would reach only this account's own devices.
	socket_devices_without(&peer_devices, refused[:])
	socket_devices_without(&own_devices, refused[:])

	if len(peer_devices) == 0 {
		return "", {kind = .Identity_Changed}
	}

	id: string
	if message_id != "" {
		cloned, allocation := strings.clone(message_id)
		if allocation != nil {
			return "", {kind = .Allocation_Failed, allocation = allocation}
		}

		id = cloned
	} else {
		id = generate_outbound_message_id()
	}

	success := false
	defer if !success {
		delete(id)
	}

	dsm, dsm_error := device_sent_message_encode(chat, protobuf)
	if dsm_error.kind != .None {
		return "", dsm_error
	}
	defer {
		crypto.zero_explicit(raw_data(dsm), len(dsm))
		delete(dsm)
	}

	padded := pad_outbound_message(protobuf)
	defer {
		crypto.zero_explicit(raw_data(padded), len(padded))
		delete(padded)
	}

	padded_dsm := pad_outbound_message(dsm)
	defer {
		crypto.zero_explicit(raw_data(padded_dsm), len(padded_dsm))
		delete(padded_dsm)
	}

	// Sessions, the outbound stanza and its content commit together.
	candidate: State_Store
	defer state_store_clear(&candidate)

	if clone_error := socket_store_clone(&candidate, socket.store); clone_error.kind != .None {
		return "", clone_error
	}

	staged := new(Socket)
	if staged == nil {
		return "", {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	extras := message_stanza_extras(protobuf)
	peer_part, peer_error := socket_group_participants_prepare(
		socket,
		staged,
		peer_devices[:],
		padded,
		"",
		extras.reaction,
	)
	if peer_error.kind != .None {
		return "", peer_error
	}
	defer socket_group_participants_destroy(&peer_part)

	own_part, own_error := socket_group_participants_prepare(
		socket,
		staged,
		own_devices[:],
		padded_dsm,
		"",
		extras.reaction,
	)
	if own_error.kind != .None {
		return "", own_error
	}
	defer socket_group_participants_destroy(&own_part)

	participant_nodes, nodes_allocation := slice.concatenate(
		[][]Binary_Node{peer_part.participant_nodes, own_part.participant_nodes},
	)
	if nodes_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = nodes_allocation}
	}
	defer delete(participant_nodes)

	children := [5]Binary_Node{{tag = "participants", content = participant_nodes}, {}, {}, {}, {}}

	count := 1
	identity: [MAX_PAIRING_IDENTITY_SIZE]u8
	if peer_part.include_identity || own_part.include_identity {
		account := &socket.auth.account
		identity_size, identity_error := pairing_signed_identity_encode(
			identity[:],
			{
				details = account.details[:account.details_size],
				account_signature_key = account.account_signature_key[:],
				account_signature = account.account_signature[:],
				device_signature = account.device_signature[:],
			},
			true,
		)
		if identity_error != .None {
			return "", {kind = .Protocol_Error}
		}

		children[1] = {
			tag     = "device-identity",
			content = identity[:identity_size],
		}

		count = 2
	}

	extra_nodes: Stanza_Extra_Nodes
	count = stanza_extras_append(&extra_nodes, extras, children[:], count)
	contact := !socket_own_user(socket, chat)
	if contact {
		count = privacy_token_append(socket.store, chat, children[:], count)
	}

	attrs := [3]Binary_Node_Attribute{{"id", id}, {"type", stanza_extras_type(extras)}, {"to", chat}}

	node := Binary_Node {
		tag     = "message",
		attrs   = attrs[:],
		content = children[:count],
	}

	size, node_measured := binary_node_encode(nil, node)
	if node_measured.kind != .Destination_Undersized {
		return "", {kind = .Binary_Failed, binary = node_measured}
	}

	wire, wire_allocation := make([]u8, size)
	if wire_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = wire_allocation}
	}
	defer delete(wire)

	if _, encoded := binary_node_encode(wire, node); encoded.kind != .None {
		return "", {kind = .Binary_Failed, binary = encoded}
	}

	if stored := state_store_set(&candidate, .Outbound_Message, id, wire); stored.kind != .None {
		return "", {kind = .State_Failed, state = stored}
	}

	if e := socket_group_content_stage(staged, chat, "", id, protobuf); e.kind != .None {
		return "", e
	}

	if commit_error := socket_store_commit(socket, &candidate); commit_error.kind != .None {
		return "", commit_error
	}

	success = true
	if write_error := socket_write(socket, wire); write_error.kind != .None {
		return id, write_error
	}

	if contact {
		socket_privacy_token_after_send(socket, chat)
	}

	return id, {}
}

// Returns an owned message ID. Caller releases it after retaining its value
// wherever application quote/confirmation tracking requires it.
socket_send_group :: proc(
	socket: ^Socket,
	group: string,
	protobuf: []u8,
	media_type: string = "",
	message_id: string = "",
	only_device: string = "",
) -> (
	string,
	Socket_Error,
) {
	if socket == nil || socket.phase != .Online || len(protobuf) + 16 > MAX_SIGNAL_PLAINTEXT_SIZE {
		return "", {kind = .Invalid_State}
	}

	if id, handled, error := socket_group_existing_send(
		socket,
		group,
		media_type,
		message_id,
		only_device,
		protobuf,
	); handled {
		return id, error
	}

	metadata, meta_err := socket_group_metadata(socket, group)
	if meta_err.kind != .None {
		return "", meta_err
	}
	defer socket_group_destroy(&metadata)

	devices, device_err := socket_group_devices(socket, metadata.metadata)
	if device_err.kind == .None && only_device != "" {
		devices, device_err = socket_group_device_select(socket, devices, only_device)
	}

	if device_err.kind != .None {
		return "", device_err
	}
	defer {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	mode := metadata.metadata.addressing_mode
	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	if mode == "lid" {
		lid, found := state_store_get(socket.store, .LID_Mapping, "self")
		if !found {
			return "", {kind = .Invalid_State}
		}

		// Resolve this borrowed value to an owned address before the next query.
		me = cast(string)lid
	}

	canonical_me, canonical_err := socket_signal_address(socket, me)
	if canonical_err.kind != .None {
		return "", canonical_err
	}
	defer delete(canonical_me)

	return socket_group_send_prepared(
		socket,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		canonical_me,
		protobuf,
		devices,
	)
}

socket_group_device_select :: proc(
	socket: ^Socket,
	devices: []string,
	only_device: string,
) -> (
	[]string,
	Socket_Error,
) {
	defer {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	if !device_user_jid_valid(only_device, true) {
		return nil, {kind = .Invalid_Config}
	}

	requested, e := socket_signal_address(socket, only_device)
	if e.kind != .None {
		return nil, e
	}
	defer delete(requested)

	selected := -1
	for jid, index in devices {
		canonical, canonical_err := socket_signal_address(socket, jid)

		if canonical_err.kind != .None {
			return nil, canonical_err
		}

		if canonical == requested {
			selected = index
		}

		delete(canonical)
	}

	if selected < 0 {
		return nil, {kind = .Invalid_Config}
	}

	selected_devices, allocation := make([]string, 1)
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	selected_devices[0] = devices[selected]
	devices[selected] = ""
	return selected_devices, {}
}

socket_group_sender_prepare :: proc(
	socket: ^Socket,
	record: ^Signal_Group_Record,
	key_name, members, only_device: string,
) -> Socket_Error {
	if snapshot, found := state_store_get(socket.store, .Sender_Key, key_name); found {
		if e := signal_group_record_decode(record, snapshot); e != .None {
			return {kind = .Group_Failed, group = e}
		}
	}

	// Fresh metadata/device discovery is used for every send. A changed
	// recipient set rotates the sender key, excluding removed devices.
	old_members, have_members := state_store_get(socket.store, .Sender_Key_Membership, key_name)
	if record.count == 0 ||
	   only_device == "" && (!have_members || !bytes.equal(old_members, transmute([]u8)members)) {
		seed, signing: [32]u8
		id_bytes: [4]u8
		crypto.rand_bytes(seed[:])
		crypto.rand_bytes(signing[:])
		crypto.rand_bytes(id_bytes[:])
		defer crypto.zero_explicit(&seed, size_of(seed))

		defer crypto.zero_explicit(&signing, size_of(signing))

		id := endian.unchecked_get_u32be(id_bytes[:])

		if e := signal_group_init_sender(record, id, seed, signing); e != .None {
			return {kind = .Group_Failed, group = e}
		}
	}

	return {}
}

socket_group_distribution_pad :: proc(
	group: string,
	record: ^Signal_Group_Record,
) -> (
	[]u8,
	Socket_Error,
) {
	distribution: [256]u8
	distribution_size, dist_err := signal_group_distribution_encode(distribution[:], record)

	if dist_err != .None {
		return nil, {kind = .Group_Failed, group = dist_err}
	}

	distro_message: [512]u8
	distro_size, message_err := text_message_encode(
		distro_message[:],
		{
			has_sender_key_distribution = true,
			sender_key_distribution = {
				group_id = group,
				distribution = distribution[:distribution_size],
				has_group_id = true,
				has_distribution = true,
			},
		},
	)

	if message_err != .None {
		return nil, {kind = .Message_Failed, message = message_err}
	}

	padded_distribution := pad_outbound_message(distro_message[:distro_size])

	return padded_distribution, {}
}

Socket_Group_Participants :: struct {
	participant_nodes:    []Binary_Node,
	participant_children: [][1]Binary_Node,
	participant_attrs:    [][1]Binary_Node_Attribute,
	ciphertexts:          [][]u8,
	enc_attrs:            [][3]Binary_Node_Attribute,
	include_identity:     bool,
}

socket_group_participants_destroy :: proc(participants: ^Socket_Group_Participants) {
	for data in participants.ciphertexts {
		delete(data)
	}

	delete(participants.ciphertexts)
	delete(participants.participant_nodes)
	delete(participants.participant_children)
	delete(participants.participant_attrs)
	delete(participants.enc_attrs)
	participants^ = {}
}

socket_group_distribution_encrypt :: proc(
	socket, staged: ^Socket,
	jid: string,
	ciphertext, padded_distribution: []u8,
) -> (
	Signal_Message_Type,
	int,
	Socket_Error,
) {
	session := new(Signal_Session)
	defer {
		signal_session_clear(session)
		free(session)
	}

	// The key query stays on the live socket. Session and identity writes do not.
	if e := socket_outgoing_session(socket, jid, session, staged.store); e.kind != .None {
		return {}, 0, e
	}

	kind, size, e := signal_session_encrypt(
		session,
		ciphertext,
		padded_distribution,
		session.remote_identity_public,
	)
	if e.kind != .None {
		return {}, 0, {kind = .Signal_Failed, signal = e}
	}

	if saved := socket_stage_session(staged, jid, session); saved.kind != .None {
		return {}, 0, saved
	}

	return kind, size, {}
}

socket_group_participants_prepare :: proc(
	socket, staged: ^Socket,
	devices: []string,
	padded_distribution: []u8,
	media_type: string,
	hide_failure := false,
) -> (
	Socket_Group_Participants,
	Socket_Error,
) {
	result: Socket_Group_Participants
	result.participant_nodes = make([]Binary_Node, len(devices))
	result.participant_children = make([][1]Binary_Node, len(devices))
	result.participant_attrs = make([][1]Binary_Node_Attribute, len(devices))
	result.ciphertexts = make([][]u8, len(devices))
	result.enc_attrs = make([][3]Binary_Node_Attribute, len(devices))
	success := false
	defer if !success {
		socket_group_participants_destroy(&result)
	}

	for jid, i in devices {
		// Room for the padded payload plus the Signal envelope.
		result.ciphertexts[i] = make([]u8, len(padded_distribution) + 2048)
		kind, size, encryption_error := socket_group_distribution_encrypt(
			socket,
			staged,
			jid,
			result.ciphertexts[i],
			padded_distribution,
		)
		if encryption_error.kind != .None {
			return {}, encryption_error
		}

		type := "msg"

		if kind == .Prekey {
			type = "pkmsg"
			result.include_identity = true
		}

		result.enc_attrs[i] = {{"v", "2"}, {"type", type}, {"mediatype", media_type}}

		attr_count := media_type == "" ? 2 : 3
		if hide_failure && media_type == "" {
			result.enc_attrs[i][2] = DECRYPT_FAIL_HIDE
			attr_count = 3
		}

		result.participant_children[i] = {
			{
				tag = "enc",
				attrs = result.enc_attrs[i][:attr_count],
				content = result.ciphertexts[i][:size],
			},
		}

		result.participant_attrs[i] = {{"jid", jid}}

		result.participant_nodes[i] = {
			tag     = "to",
			attrs   = result.participant_attrs[i][:],
			content = result.participant_children[i][:],
		}
	}

	success = true
	return result, {}
}

socket_group_sender_stage :: proc(
	staged: ^Socket,
	record: ^Signal_Group_Record,
	key_name, members, only_device: string,
) -> Socket_Error {
	group_snapshot := make([]u8, MAX_STATE_RECORD_SIZE)
	defer {
		crypto.zero_explicit(raw_data(group_snapshot), len(group_snapshot)); delete(group_snapshot)
	}

	group_size, stored := signal_group_record_encode(group_snapshot, record)
	if stored != .None {
		return {kind = .Group_Failed, group = stored}
	}

	if e := state_store_set(staged.store, .Sender_Key, key_name, group_snapshot[:group_size]);
	   e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	if only_device == "" {
		if e := state_store_set(
			staged.store,
			.Sender_Key_Membership,
			key_name,
			transmute([]u8)members,
		); e.kind != .None {
			return {kind = .State_Failed, state = e}
		}
	}

	return socket_peer_touch(staged, staged.store, PEER_ACTIVITY_SENDER_KEY, key_name)
}

// extras is message_stanza_extras of the plaintext: the poll meta and the
// native flow biz children WhatsApp expects for those payloads.
socket_group_stanza_wire :: proc(
	group, mode, only_device, id: string,
	ciphertext, identity: []u8,
	participant_nodes: []Binary_Node,
	include_identity: bool,
	extras: Stanza_Extras = {},
) -> (
	[]u8,
	Socket_Error,
) {
	// whatsmeow and Baileys both name the media type on the skmsg.
	skmsg_attrs: [4]Binary_Node_Attribute
	skmsg_attrs[0], skmsg_attrs[1] = {"v", "2"}, {"type", "skmsg"}
	skmsg_count := 2
	if extras.media_type != "" {
		skmsg_attrs[skmsg_count] = {"mediatype", extras.media_type}
		skmsg_count += 1
	}

	if extras.reaction {
		skmsg_attrs[skmsg_count] = DECRYPT_FAIL_HIDE
		skmsg_count += 1
	}

	children := [5]Binary_Node {
		{
			tag = "enc",
			attrs = skmsg_attrs[:skmsg_count],
			content = ciphertext,
		},
		{tag = "participants", content = participant_nodes[:]},
		{tag = "device-identity", content = identity},
		{},
		{},
	}

	child_count := include_identity ? 3 : 2
	extra_nodes: Stanza_Extra_Nodes
	child_count = stanza_extras_append(&extra_nodes, extras, children[:], child_count)
	stanza_type := stanza_extras_type(extras)

	effective_mode := mode
	if effective_mode == "" {
		effective_mode = "pn"
	}

	node := Binary_Node {
		tag     = "message",
		content = children[:child_count],
	}

	node_attrs := [5]Binary_Node_Attribute {
		{"id", id},
		{"type", stanza_type},
		{"to", group},
		{"addressing_mode", effective_mode},
		{"participant", only_device},
	}

	node.attrs = node_attrs[:only_device == "" ? 4 : 5]
	size, measured := binary_node_encode(nil, node)
	if measured.kind != .Destination_Undersized {
		return nil, {kind = .Binary_Failed, binary = measured}
	}

	wire := make([]u8, size)
	_, encoded := binary_node_encode(wire, node)
	if encoded.kind != .None {
		delete(wire)
		return nil, {kind = .Binary_Failed, binary = encoded}
	}

	return wire, {}
}

socket_group_stanza_encode :: proc(
	socket: ^Socket,
	group, mode, only_device, id: string,
	ciphertext: []u8,
	participants: ^Socket_Group_Participants,
	extras: Stanza_Extras = {},
) -> (
	[]u8,
	Socket_Error,
) {
	identity: [MAX_PAIRING_IDENTITY_SIZE]u8
	identity_size := 0
	if participants.include_identity {
		a := &socket.auth.account
		n, e := pairing_signed_identity_encode(
			identity[:],
			{
				details = a.details[:a.details_size],
				account_signature_key = a.account_signature_key[:],
				account_signature = a.account_signature[:],
				device_signature = a.device_signature[:],
			},
			true,
		)
		if e != .None {
			return nil, {kind = .Protocol_Error}
		}

		identity_size = n
	}

	return socket_group_stanza_wire(
		group,
		mode,
		only_device,
		id,
		ciphertext,
		identity[:identity_size],
		participants.participant_nodes,
		participants.include_identity,
		extras,
	)
}

// The people a group message is encrypted for, by user and not by device, so
// that a member's new device can still ask for it. "p" and "l" stand for the
// phone number and LID servers: a string with "@" is encoded as one JID.
group_recipient_token :: proc(dst: []u8, jid: string) -> (string, bool) {
	canonical: [MAX_BARE_JID_SIZE + 16]u8
	bare_storage: [MAX_BARE_JID_SIZE]u8
	bare, ok := jid_bare(bare_storage[:], jid_hosted_canonical(canonical[:], jid))
	if !ok {
		return "", false
	}

	bare = jid_legacy_domain_normalize(bare_storage[:], bare)
	at := strings.index_byte(bare, '@')
	if at + 1 > len(dst) {
		return "", false
	}

	switch bare[at + 1:] {
	case "s.whatsapp.net":
		dst[0] = 'p'
	case "lid":
		dst[0] = 'l'
	case:
		return "", false
	}

	n := copy(dst[1:], bare[:at])

	return cast(string)dst[:n + 1], true
}

// Returns an owned list. The devices of one user follow each other.
group_recipients_encode :: proc(devices: []string) -> (string, Socket_Error) {
	list := strings.builder_make()
	previous_storage, storage: [MAX_BARE_JID_SIZE]u8
	previous := ""

	for device in devices {
		token, ok := group_recipient_token(storage[:], device)
		if !ok {
			strings.builder_destroy(&list)

			return "", {kind = .Invalid_Config}
		}

		if token == previous {
			continue
		}

		if previous != "" {
			strings.write_byte(&list, ' ')
		}

		strings.write_string(&list, token)
		previous = cast(string)previous_storage[:copy(previous_storage[:], token)]
	}

	return strings.to_string(list), {}
}

// Reports whether jid, under its phone number or its recorded LID, is on a
// list of group_recipients_encode.
group_recipient_listed :: proc(store: ^State_Store, recipients, jid: string) -> bool {
	canonical: [MAX_BARE_JID_SIZE + 16]u8
	bare_storage, alias_storage: [MAX_BARE_JID_SIZE]u8
	bare, ok := jid_bare(bare_storage[:], jid_hosted_canonical(canonical[:], jid))
	if !ok {
		return false
	}

	bare = jid_legacy_domain_normalize(bare_storage[:], bare)
	alias, _ := jid_alias_store(store, alias_storage[:], bare)

	for name in ([2]string{bare, alias}) {
		storage: [MAX_BARE_JID_SIZE]u8
		token := group_recipient_token(storage[:], name) or_continue
		rest := recipients

		for entry in strings.split_iterator(&rest, " ") {
			if entry == token {
				return true
			}
		}
	}

	return false
}

// The owned recipient list saved with a message. found reports the message.
group_recipients_stored :: proc(
	store: ^State_Store,
	id: string,
) -> (
	recipients: string,
	found: bool,
	error: Socket_Error,
) {
	content, exists := state_store_get(store, .Outbound_Content, id)
	if !exists {
		return "", false, {}
	}

	document, decoded := binary_node_decode(content)
	if decoded.kind != .None {
		return "", false, {kind = .Binary_Failed, binary = decoded}
	}
	defer binary_document_destroy(&document)

	list, _ := node_attr(document.root, "recipients")
	owned, allocation := strings.clone(list)
	if allocation != nil {
		return "", false, {kind = .Allocation_Failed, allocation = allocation}
	}

	return owned, true, {}
}

// recipients is empty for a private message.
socket_group_content_stage :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf: []u8,
	recipients := "",
) -> Socket_Error {
	// Ratchets and the exact ciphertext share one atomic transaction. Reconnect
	// can replay this stanza without ever regenerating a used message key.
	created := fmt.aprintf("%d", time.to_unix_seconds(time.now()))
	defer delete(created)

	attrs := [4]Binary_Node_Attribute {
		{"to", group},
		{"mediatype", media_type},
		{"t", created},
		{"recipients", recipients},
	}

	saved_content := Binary_Node {
		tag     = "saved",
		attrs   = attrs[:recipients == "" ? 3 : 4],
		content = protobuf,
	}

	content_size, _ := binary_node_encode(nil, saved_content)
	content_wire := make([]u8, content_size)
	defer delete(content_wire)

	if _, e := binary_node_encode(content_wire, saved_content); e.kind != .None {
		return {kind = .Binary_Failed, binary = e}
	}

	if e := state_store_set(socket.store, .Outbound_Content, id, content_wire); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

// Receipt-triggered device retries must reencrypt for that device; an ordinary
// repeated pending send instead reuses its exact durable ciphertext.
socket_group_existing_send :: proc(
	socket: ^Socket,
	group, media_type, id, only_device: string,
	protobuf: []u8,
) -> (
	string,
	bool,
	Socket_Error,
) {
	if id == "" {
		return "", false, {}
	}

	if _, error := socket_group_existing_intent(socket, group, media_type, id, protobuf);
	   error.kind != .None {
		return "", true, error
	}

	if only_device == "" {
		if wire, pending := state_store_get(socket.store, .Outbound_Message, id); pending {
			owned, error := socket_group_pending_replay(socket, id, wire)
			return owned, true, error
		}
	}

	// No durable ACK marker exists; absence of wire must not fabricate success.
	// Equal retained content without pending wire keeps the existing resend path.
	return "", false, {}
}

// Explicit IDs name an immutable intent while its content is retained. Reusing
// one for a different destination or payload must not replace a pending packet.
socket_group_existing_intent :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf: []u8,
) -> (
	bool,
	Socket_Error,
) {
	if !socket_inbox_id_valid(id) {
		return false, {kind = .Invalid_Config}
	}

	if socket.store == nil || !socket.store.initialized {
		return false, {kind = .Invalid_State}
	}

	content, exists := state_store_get(socket.store, .Outbound_Content, id)
	if !exists {
		if _, pending := state_store_get(socket.store, .Outbound_Message, id); pending {
			return false, {kind = .Invalid_State}
		}

		return false, {}
	}

	document, decoded := binary_node_decode(content)
	if decoded.kind != .None {
		return false, {kind = .Binary_Failed, binary = decoded}
	}
	defer binary_document_destroy(&document)

	stored_group, _ := node_attr(document.root, "to")
	stored_media, _ := node_attr(document.root, "mediatype")
	stored_protobuf, valid := document.root.content.([]u8)
	if document.root.tag != "saved" || !valid {
		return false, {kind = .Protocol_Error}
	}

	if group != stored_group || media_type != stored_media {
		return false, {kind = .Invalid_Config}
	}

	if !bytes.equal(protobuf, stored_protobuf) {
		return false, {kind = .Invalid_Config}
	}

	return true, {}
}

// Replay uses the committed packet, never a second Signal encryption. A retained
// content record without pending wire is not treated as an ACK receipt here.
socket_group_pending_replay :: proc(
	socket: ^Socket,
	message_id: string,
	pending: []u8,
) -> (
	string,
	Socket_Error,
) {
	id, id_error := strings.clone(message_id)

	if id_error != nil {
		return "", {kind = .Allocation_Failed, allocation = id_error}
	}

	wire, wire_error := make([]u8, len(pending))

	if wire_error != nil {
		delete(id)
		return "", {kind = .Allocation_Failed, allocation = wire_error}
	}
	defer {
		crypto.zero_explicit(raw_data(wire), len(wire))
		delete(wire)
	}

	copy(wire, pending)

	return id, socket_write(socket, wire)
}

socket_group_outbound_stage :: proc(
	socket: ^Socket,
	group, media_type, id, only_device, recipients: string,
	protobuf, wire: []u8,
) -> Socket_Error {
	if _, intent_error := socket_group_existing_intent(socket, group, media_type, id, protobuf);
	   intent_error.kind != .None {
		return intent_error
	}

	// A resend to one device keeps the people the message was first sent to.
	stored: string
	defer delete(stored)

	names := recipients
	if only_device != "" {
		found: bool
		stored_error: Socket_Error
		stored, found, stored_error = group_recipients_stored(socket.store, id)
		if stored_error.kind != .None {
			return stored_error
		}

		if found {
			names = stored
		}
	}

	if content_error := socket_group_content_stage(socket, group, media_type, id, protobuf, names);
	   content_error.kind != .None {
		return content_error
	}

	if e := state_store_set(socket.store, .Outbound_Message, id, wire); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

socket_group_outbound_commit :: proc(
	socket: ^Socket,
	group, media_type, id, only_device, recipients: string,
	protobuf, wire: []u8,
) -> Socket_Error {
	if e := socket_group_outbound_stage(
		socket,
		group,
		media_type,
		id,
		only_device,
		recipients,
		protobuf,
		wire,
	);
	   e.kind != .None {
		return e
	}

	if e := state_store_save(socket.store, socket.config.state_path); e.kind != .None {
		return socket_fail(socket, {kind = .State_Failed, state = e})
	}

	return {}
}

socket_group_dispatch :: proc(
	socket, staged: ^Socket,
	group, mode, media_type, message_id, only_device, recipients: string,
	protobuf, ciphertext: []u8,
	participants: ^Socket_Group_Participants,
) -> (
	string,
	Socket_Error,
) {
	id := generate_outbound_message_id()
	if message_id != "" {
		delete(id)
		id = strings.clone(message_id)
	}

	success := false
	defer if !success {
		delete(id)
	}

	group_extras := message_stanza_extras(protobuf)
	group_extras.media_type = media_type
	wire, wire_error := socket_group_stanza_encode(
		socket,
		group,
		mode,
		only_device,
		id,
		ciphertext,
		participants,
		group_extras,
	)
	if wire_error.kind != .None {
		return "", wire_error
	}
	defer delete(wire)

	if stage_error := socket_group_outbound_stage(
		staged,
		group,
		media_type,
		id,
		only_device,
		recipients,
		protobuf,
		wire,
	);
	   stage_error.kind != .None {
		return "", stage_error
	}

	if commit_error := socket_store_commit(socket, staged.store); commit_error.kind != .None {
		// Every failed group snapshot ends the connection. The candidate is discarded.
		if socket.phase != .Failed {
			return "", socket_fail(socket, commit_error)
		}

		return "", commit_error
	}

	success = true
	if e := socket_write(socket, wire); e.kind != .None {
		return id, e
	}

	return id, {}
}

socket_group_payload_send :: proc(
	socket, staged: ^Socket,
	group, mode, media_type, message_id, only_device, key_name, members, recipients: string,
	protobuf: []u8,
	record: ^Signal_Group_Record,
	participants: ^Socket_Group_Participants,
) -> (
	string,
	Socket_Error,
) {
	padded := pad_outbound_message(protobuf)
	defer {
		crypto.zero_explicit(raw_data(padded), len(padded))
		delete(padded)
	}

	ciphertext := make([]u8, len(padded) + 256)
	defer delete(ciphertext)

	cipher_size, group_err := signal_group_encrypt(ciphertext, record, padded)
	if group_err != .None {
		return "", {kind = .Group_Failed, group = group_err}
	}

	if stage_error := socket_group_sender_stage(staged, record, key_name, members, only_device);
	   stage_error.kind != .None {
		return "", stage_error
	}

	return socket_group_dispatch(
		socket,
		staged,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		recipients,
		protobuf,
		ciphertext[:cipher_size],
		participants,
	)
}

socket_group_send_prepared :: proc(
	socket: ^Socket,
	group, mode, media_type, message_id, only_device, canonical_me: string,
	protobuf: []u8,
	devices: []string,
) -> (
	string,
	Socket_Error,
) {
	key_name := fmt.aprintf("%s|%s", group, canonical_me)
	defer delete(key_name)

	record := new(Signal_Group_Record)
	defer {
		signal_group_record_clear(record)
		free(record)
	}

	members := strings.join(devices[:], "\n")
	defer delete(members)

	// A device refused below stays named: it can ask again once it is trusted.
	named, named_error := group_recipients_encode(devices)
	if named_error.kind != .None {
		return "", named_error
	}
	defer delete(named)

	// Key queries finish before the copy below.
	refused := make([dynamic]string)
	defer delete(refused)

	if e := socket_sessions_prefetch(socket, devices, &refused); e.kind != .None {
		return "", e
	}

	// A device refused under strict_identity must not read this message. The
	// membership of the remaining devices differs from the stored one, so the
	// sender key rotates unless the device was already left out of it. The
	// stored membership leaves it out, so the key rotates again once it is
	// trusted.
	delivered := members
	filtered: string
	defer delete(filtered)

	kept := make([dynamic]string)
	defer delete(kept)

	recipients := devices

	if len(refused) > 0 {
		if only_device != "" || len(refused) == len(devices) {
			return "", {kind = .Identity_Changed}
		}

		filtered_error: Socket_Error
		filtered, filtered_error = socket_group_members_without(devices, refused[:])
		if filtered_error.kind != .None {
			return "", filtered_error
		}

		delivered = filtered

		if _, e := append(&kept, ..devices); e != nil {
			return "", {kind = .Allocation_Failed, allocation = e}
		}

		socket_devices_without(&kept, refused[:])
		recipients = kept[:]
	}

	// Sessions, the sender key, and the outbound stanza commit together.
	// Nothing between this copy and the commit waits on the network.
	candidate: State_Store
	defer state_store_clear(&candidate)

	if err := socket_store_clone(&candidate, socket.store); err.kind != .None {
		return "", err
	}

	staged := new(Socket)
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	if sender_error := socket_group_sender_prepare(staged, record, key_name, delivered, only_device);
	   sender_error.kind != .None {
		return "", sender_error
	}

	padded_distribution, distribution_error := socket_group_distribution_pad(group, record)
	if distribution_error.kind != .None {
		return "", distribution_error
	}
	defer {
		crypto.zero_explicit(raw_data(padded_distribution), len(padded_distribution))
		delete(padded_distribution)
	}

	participants, participant_error := socket_group_participants_prepare(
		socket,
		staged,
		recipients,
		padded_distribution,
		media_type,
		message_stanza_extras(protobuf).reaction,
	)
	if participant_error.kind != .None {
		return "", participant_error
	}
	defer socket_group_participants_destroy(&participants)

	return socket_group_payload_send(
		socket,
		staged,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		key_name,
		delivered,
		named,
		protobuf,
		record,
		&participants,
	)
}

socket_group_members_without :: proc(devices, skipped: []string) -> (string, Socket_Error) {
	kept := make([dynamic]string, 0, len(devices))
	defer delete(kept)

	for device in devices {
		if !slice.contains(skipped, device) {
			if _, e := append(&kept, device); e != nil {
				return "", {kind = .Allocation_Failed, allocation = e}
			}
		}
	}

	joined, e := strings.join(kept[:], "\n")
	if e != nil {
		return "", {kind = .Allocation_Failed, allocation = e}
	}

	return joined, {}
}

socket_stage_session :: proc(
	socket: ^Socket,
	jid: string,
	session: ^Signal_Session,
) -> Socket_Error {
	base, suffix := jid, ""

	if at := strings.index_byte(jid, '#'); at >= 0 {
		base = jid[:at]
		suffix = jid[at:]
	}

	canonical, e := socket_signal_address(socket, base)
	if e.kind != .None {
		return e
	}
	defer delete(canonical)

	address := fmt.aprintf("%s%s", canonical, suffix)
	defer delete(address)

	buffer := make([]u8, MAX_SIGNAL_SESSION_STORE_SIZE)
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	n, err := signal_session_encode(buffer, session)

	if err.kind != .None {
		return {kind = .Signal_Failed, signal = err}
	}

	if e := state_store_set(socket.store, .Session, address, buffer[:n]); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return socket_peer_touch(socket, socket.store, PEER_ACTIVITY_SESSION, canonical)
}

socket_outgoing_session :: proc(
	socket: ^Socket,
	jid: string,
	session: ^Signal_Session,
	records: ^State_Store = nil,
) -> Socket_Error {
	if socket == nil {
		return {kind = .Invalid_State}
	}

	// records is the candidate during a group send. Queries stay on socket.
	store := records if records != nil else socket.store

	if store == nil || !store.initialized {
		return {kind = .Invalid_State}
	}

	address, address_err := socket_signal_address_store(store, jid)
	if address_err.kind != .None {
		return address_err
	}
	defer delete(address)

	if data, found := state_store_get(store, .Session, address); found {
		return socket_outgoing_session_cached(store, session, data, address)
	}

	// Sends set up missing sessions with socket_sessions_prefetch before they
	// copy the store. A transaction never waits on the network.
	return {kind = .Invalid_State}
}

// Fetch keys and set up a session for each device that has none, before a
// send copies the store. The key query waits on the network and other stanzas
// are processed meanwhile, so no copy may be held across it: a commit from an
// older copy would undo whatever they saved. Each device gets its own short
// transaction. Devices refused under strict_identity are added to refused.
socket_sessions_prefetch :: proc(
	socket: ^Socket,
	jids: []string,
	refused: ^[dynamic]string,
) -> Socket_Error {
	for jid in jids {
		address, address_error := socket_signal_address(socket, jid)
		if address_error.kind != .None {
			return address_error
		}

		_, known := state_store_get(socket.store, .Session, address)
		delete(address)

		if known {
			continue
		}

		id_buffer: [128]u8
		id := socket_next_iq_id(socket, id_buffer[:])
		doc, query_error := socket_outgoing_keys_query(socket, jid, id)
		if query_error.kind != .None {
			return query_error
		}
		defer binary_document_destroy(&doc)

		requested := [1]string{jid}
		bundles: [1]Remote_Key_Bundle
		if _, e := device_keys_response_decode(doc.root, requested[:], id, bundles[:]); e.kind != .None {
			return {kind = .Device_Failed, device = e}
		}

		changes := socket.identity_change_count
		establish_error := socket_session_establish(socket, jid, &bundles[0].bundle)

		if establish_error.kind == .Identity_Changed && socket.identity_change_count != changes {
			if _, e := append(refused, jid); e != nil {
				return {kind = .Allocation_Failed, allocation = e}
			}

			continue
		}

		if establish_error.kind != .None {
			return establish_error
		}
	}

	return {}
}

// Check a fetched bundle against the pin and commit a new session for it.
// Nothing between the copy and the commit waits on the network.
socket_session_establish :: proc(
	socket: ^Socket,
	jid: string,
	bundle: ^Signal_Prekey_Bundle,
) -> Socket_Error {
	candidate: State_Store
	defer state_store_clear(&candidate)

	if e := socket_store_clone(&candidate, socket.store); e.kind != .None {
		return e
	}

	address, address_error := socket_signal_address_store(&candidate, jid)
	if address_error.kind != .None {
		return address_error
	}
	defer delete(address)

	// A message processed during the key query can have set one up.
	if _, found := state_store_get(&candidate, .Session, address); found {
		return {}
	}

	if identity_error := socket_outgoing_identity_validate(
		&candidate,
		address,
		bundle,
		socket.config.require_pinned_identity,
	); identity_error.kind != .None {
		if trust_error := socket_outgoing_identity_change(socket, &candidate, jid, address, bundle);
		   trust_error.kind != .None {
			return trust_error
		}
	}

	session := new(Signal_Session)
	if session == nil {
		return {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer {
		signal_session_clear(session)
		free(session)
	}

	if err := signal_session_init_initiator(
		session,
		socket.auth.credentials.identity_private,
		socket.auth.credentials.registration_id,
		bundle^,
		bundle.identity_public,
	); err.kind != .None {
		return {kind = .Signal_Failed, signal = err}
	}

	if e := state_store_set(&candidate, .Identity, address, bundle.identity_public[:]);
	   e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	staged := new(Socket)
	if staged == nil {
		return {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	if e := socket_stage_session(staged, jid, session); e.kind != .None {
		return e
	}

	return socket_store_commit(socket, &candidate)
}

// Remove refused devices from a device list, keeping its order.
socket_devices_without :: proc(devices: ^[dynamic]string, refused: []string) {
	kept := 0

	for device in devices^ {
		if !slice.contains(refused, device) {
			devices[kept] = device
			kept += 1
		}
	}

	resize(devices, kept)
}

socket_outgoing_identity_validate :: proc(
	store: ^State_Store,
	address: string,
	bundle: ^Signal_Prekey_Bundle,
	require_pinned_identity: bool,
) -> Socket_Error {
	if old, found := state_store_get(store, .Identity, address); found {
		if len(old) != 32 || crypto.compare_constant_time(old, bundle.identity_public[:]) != 1 {
			return {kind = .Identity_Changed}
		}
	} else if require_pinned_identity {
		return {kind = .Identity_Changed}
	}

	return {}
}

// A fetched bundle carries a key other than the pinned one. Accept it, or
// under strict_identity refuse this device with Identity_Changed.
socket_outgoing_identity_change :: proc(
	socket: ^Socket,
	store: ^State_Store,
	jid, address: string,
	bundle: ^Signal_Prekey_Bundle,
) -> Socket_Error {
	pin, pinned := state_store_get(store, .Identity, address)
	if !pinned || len(pin) != 32 {
		// Under require_pinned_identity the application pins keys itself.
		// Report the unpinned key so a fanout skips only this device.
		if !pinned && socket.config.require_pinned_identity {
			socket_identity_change_note(socket, jid, {}, bundle.identity_public, false, false)
		}

		return {kind = .Identity_Changed}
	}

	previous: [32]u8
	copy(previous[:], pin)

	if socket_identity_strict(socket) {
		socket_identity_change_note(socket, jid, previous, bundle.identity_public, false, false)

		return {kind = .Identity_Changed}
	}

	if e := socket_identity_replace_stage(store, address, bundle.identity_public); e.kind != .None {
		return e
	}

	socket_identity_change_stage(socket, jid, address, previous, bundle.identity_public)

	return {}
}

socket_outgoing_session_cached :: proc(
	store: ^State_Store,
	session: ^Signal_Session,
	data: []u8,
	address: string,
) -> Socket_Error {
	if e := signal_session_decode(session, data); e.kind != .None {
		return {kind = .Signal_Failed, signal = e}
	}

	identity, pinned := state_store_get(store, .Identity, address)
	if !pinned ||
	   len(identity) != 32 ||
	   crypto.compare_constant_time(identity, session.remote_identity_public[:]) != 1 {
		return {kind = .Identity_Changed}
	}

	return {}
}

socket_outgoing_keys_query :: proc(
	socket: ^Socket,
	jid, id: string,
) -> (
	Binary_Document,
	Socket_Error,
) {
	return socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"xmlns", "encrypt"},
				{"type", "get"},
				{"to", "@s.whatsapp.net"},
				{"id", id},
			},
			content = []Binary_Node {
				{
					tag = "key",
					content = []Binary_Node {
						{tag = "user", attrs = []Binary_Node_Attribute{{"jid", jid}}},
					},
				},
			},
		},
	)
}

socket_group_devices :: proc(
	socket: ^Socket,
	group: Group_Metadata,
) -> (
	result: []string,
	err: Socket_Error,
) {
	users := make([dynamic]string)
	defer {
		for user in users {
			delete(user)
		}

		delete(users)
	}

	if users_error := socket_group_users_collect(group, &users); users_error.kind != .None {
		return nil, users_error
	}

	devices := make([dynamic]string)
	success := false

	defer if !success {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	lid_bytes, have_lid := state_store_get(socket.store, .LID_Mapping, "self")
	// Discovery IQs can replace the store while we are filtering its device lists.
	lid, allocation := strings.clone(cast(string)lid_bytes)
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}
	defer delete(lid)

	for start := 0; start < len(users); start += MAX_DEVICE_QUERY_USERS {
		batch := users[start:min(start + MAX_DEVICE_QUERY_USERS, len(users))]
		if batch_error := socket_group_devices_batch(
			socket,
			batch,
			&devices,
			me,
			lid,
			have_lid,
			skip_hosted = true,
		); batch_error.kind != .None {
			return nil, batch_error
		}
	}

	result, allocation = slice.clone(devices[:])
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	delete(devices)
	success = true

	return result, {}
}

socket_group_users_collect :: proc(
	group: Group_Metadata,
	users: ^[dynamic]string,
) -> Socket_Error {
	for p in group.participants {
		jid := p.jid

		if group.addressing_mode == "lid" && !strings.has_suffix(jid, "@lid") {
			jid = p.lid
		}

		if group.addressing_mode != "lid" && !strings.has_suffix(jid, "@s.whatsapp.net") {
			jid = p.phone_number
		}

		user, _, parse_err := pairing_jid_decode(jid)

		if parse_err.kind != .None {
			return {kind = .Invalid_Config}
		}

		domain := jid[strings.index_byte(jid, '@') + 1:]
		if domain == "c.us" {
			domain = "s.whatsapp.net"
		}

		normalized, allocation := strings.concatenate({user, "@", domain})
		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		if !device_user_jid_valid(normalized, false) {
			delete(normalized)
			return {kind = .Invalid_Config}
		}

		if slice.contains(users^[:], normalized) {
			delete(normalized)
			continue
		}

		if _, err := append(users, normalized); err != nil {
			delete(normalized)
			return {kind = .Allocation_Failed, allocation = err}
		}
	}

	return {}
}

// Group sends leave hosted devices out, as whatsmeow does: they live on the
// hosted servers and take no sender key distribution.
socket_group_devices_append :: proc(
	storage: []Remote_Device,
	devices: ^[dynamic]string,
	me, lid: string,
	have_lid: bool,
	skip_hosted := false,
) -> Socket_Error {
	for device in storage {
		if skip_hosted && device.is_hosted {
			continue
		}

		buffer: [128]u8
		jid, jid_err := remote_device_jid(buffer[:], device)

		if jid_err.kind != .None {
			return {kind = .Device_Failed, device = jid_err}
		}

		if socket_same_device(jid, me) || have_lid && socket_same_device(jid, lid) {
			continue
		}

		if slice.contains(devices^[:], jid) {
			continue
		}

		owned_jid, allocation := strings.clone(jid)
		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		if _, err := append(devices, owned_jid); err != nil {
			delete(owned_jid)
			return {kind = .Allocation_Failed, allocation = err}
		}
	}

	return {}
}

socket_group_devices_batch :: proc(
	socket: ^Socket,
	batch: []string,
	devices: ^[dynamic]string,
	me, lid: string,
	have_lid: bool,
	skip_hosted := false,
) -> Socket_Error {
	query_buffer, allocation := make([]u8, 65536)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}
	defer delete(query_buffer)

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	n, encoded := devices_query_encode(query_buffer, batch, id)
	if encoded.kind != .None {
		return {kind = .Device_Failed, device = encoded}
	}

	query, decoded := binary_node_decode(query_buffer[:n])
	if decoded.kind != .None {
		return {kind = .Binary_Failed, binary = decoded}
	}
	defer binary_document_destroy(&query)

	doc, query_err := socket_query(socket, query.root)
	if query_err.kind != .None {
		return query_err
	}
	defer binary_document_destroy(&doc)

	_, measured := devices_response_decode(doc.root, batch, id, nil)
	if measured.kind != .None && measured.kind != .Destination_Undersized {
		return {kind = .Device_Failed, device = measured}
	}

	storage, storage_error := make([]Remote_Device, measured.required)
	if storage_error != nil {
		return {kind = .Allocation_Failed, allocation = storage_error}
	}
	defer delete(storage)

	count, parsed := devices_response_decode(doc.root, batch, id, storage)
	if parsed.kind != .None {
		return {kind = .Device_Failed, device = parsed}
	}

	return socket_group_devices_append(storage[:count], devices, me, lid, have_lid, skip_hosted)
}

pad_outbound_message :: proc(message: []u8) -> []u8 {
	byte: [1]u8
	crypto.rand_bytes(byte[:])
	n := cast(int)(byte[0] & 15) + 1
	result := make([]u8, len(message) + n)
	copy(result, message)
	for &c in result[len(message):] {
		c = cast(u8)n
	}

	return result
}

generate_outbound_message_id :: proc() -> string {
	random: [9]u8
	crypto.rand_bytes(random[:])
	return fmt.aprintf("3EB0%02X", string(random[:]))
}

socket_same_device :: proc(a, b: string) -> bool {
	au, ad, ae := pairing_jid_decode(a)
	bu, bd, be := pairing_jid_decode(b)

	if ae.kind != .None || be.kind != .None || au != bu || ad != bd {
		return false
	}

	a_lid := strings.has_suffix(a, "@lid")
	b_lid := strings.has_suffix(b, "@lid")

	return a_lid == b_lid
}

// Atomically persist the primary device ratchet and ciphertext before writing the peer stanza.
socket_send_primary_device_message :: proc(
	socket: ^Socket,
	id: string,
	message: []u8,
	history := false,
	placeholder_resend := false,
) -> Socket_Error {
	me := string(socket.auth.account.jid[:socket.auth.account.jid_size])
	user, _, e := pairing_jid_decode(me)
	if e.kind != .None {
		return {kind = .Invalid_State}
	}

	server := "@lid" if strings.has_suffix(me, "@lid") else "@s.whatsapp.net"
	jid := fmt.aprintf("%s%s", user, server)
	defer delete(jid)

	padded := pad_outbound_message(message)
	defer delete(padded)

	session := new(Signal_Session)
	defer {signal_session_clear(session); free(session)}

	encryption_jid := jid
	owned_lid: string
	defer delete(owned_lid)

	if own_lid, known := state_store_get(socket.store, .LID_Mapping, "self");
	   known && strings.has_suffix(jid, "@s.whatsapp.net") {
		lid_user, _, invalid := pairing_jid_decode(string(own_lid))
		if invalid.kind != .None || !strings.has_suffix(string(own_lid), "@lid") {
			return {kind = .Protocol_Error}
		}

		owned_lid = fmt.aprintf("%s@lid", lid_user)
		if err := socket_record_lid_mapping(socket, jid, owned_lid); err.kind != .None {
			return err
		}

		// Keep an owned value across the prekey IQ, which can replace the store.
		encryption_jid = owned_lid
	}

	refused := make([dynamic]string)
	defer delete(refused)

	if err := socket_sessions_prefetch(socket, []string{encryption_jid}, &refused); err.kind != .None {
		return err
	}

	if len(refused) > 0 {
		return {kind = .Identity_Changed}
	}

	if err := socket_outgoing_session(socket, encryption_jid, session); err.kind != .None {
		return err
	}

	cipher: [2048]u8
	kind, n, encrypt_err := signal_session_encrypt(
		session,
		cipher[:],
		padded,
		session.remote_identity_public,
	)
	if encrypt_err.kind != .None {
		return {kind = .Signal_Failed, signal = encrypt_err}
	}

	enc_type := "pkmsg" if kind == .Prekey else "msg"
	children := [3]Binary_Node {
		{tag = "meta", attrs = []Binary_Node_Attribute{{"appdata", "default"}}},
		{
			tag = "enc",
			attrs = []Binary_Node_Attribute{{"v", "2"}, {"type", enc_type}},
			content = cipher[:n],
		},
		{},
	}

	count := 2
	identity: [2048]u8
	if kind == .Prekey {
		acc := &socket.auth.account
		size, error := pairing_signed_identity_encode(
			identity[:],
			{
				details = acc.details[:acc.details_size],
				account_signature_key = acc.account_signature_key[:],
				account_signature = acc.account_signature[:],
				device_signature = acc.device_signature[:],
			},
			true,
		)
		if error != .None {
			return {kind = .Protocol_Error}
		}

		children[2] = {
			tag     = "device-identity",
			content = identity[:size],
		}

		count = 3
	}

	attrs := [6]Binary_Node_Attribute {
		{"id", id},
		{"type", "text"},
		{"category", "peer"},
		{"to", jid},
		{"push_priority", "high"},
		{"privacy_sensitive", "1"},
	}

	attr_count := 5
	if history || placeholder_resend {
		attrs[4].value = "high_force"
	}

	if history {
		attr_count = 6
	}

	node := Binary_Node {
		tag     = "message",
		attrs   = attrs[:attr_count],
		content = children[:count],
	}

	wire: [8192]u8
	size, error := binary_node_encode(wire[:], node)
	if error.kind != .None {
		return {kind = .Binary_Failed, binary = error}
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	if err := socket_store_clone(&candidate, socket.store); err.kind != .None {
		return err
	}

	staged := new(Socket)
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention
	if err := socket_stage_session(staged, encryption_jid, session); err.kind != .None {
		return err
	}

	if err := state_store_set(&candidate, .Outbound_Message, id, wire[:size]); err.kind != .None {
		return {kind = .State_Failed, state = err}
	}

	if err := socket_store_commit(socket, &candidate); err.kind != .None {
		return err
	}

	if err := socket_write(socket, wire[:size]); err.kind != .None {
		return err
	}

	return {}
}

// Stanza parts that WhatsApp clients add for some payloads. A poll carries a
// meta polltype child. A buttons or list message carries a biz child, which
// recipients' apps look for before showing the buttons; a list is also a
// media stanza.
// Recipients' apps show a reaction sent with stanza type "reaction" only
// when every enc node carries this attribute, as whatsmeow and Baileys send
// it. It asks the recipient to hide a reaction it cannot decrypt instead of
// showing a failure.
DECRYPT_FAIL_HIDE :: Binary_Node_Attribute{"decrypt-fail", "hide"}

Stanza_Extras :: struct {
	poll_type:   string, // "creation" or "vote"
	native_flow: bool, // an interactive message with native flow buttons
	reaction:    bool, // a reactionMessage or an encReactionMessage
	media:       bool, // a kind both upstreams send with type="media"
	media_type:  string, // the caller's mediatype, carried on a group skmsg
}

Stanza_Extra_Nodes :: struct {
	meta_attrs:        [1]Binary_Node_Attribute,
	interactive_attrs: [2]Binary_Node_Attribute,
	native_flow_attrs: [2]Binary_Node_Attribute,
	interactive:       [1]Binary_Node,
	native_flow:       [1]Binary_Node,
}

message_stanza_extras :: proc(protobuf: []u8) -> Stanza_Extras {
	return {
		poll_type = message_poll_type(protobuf),
		native_flow = message_native_flow(protobuf, 0),
		reaction = message_reaction(protobuf, 0),
		media = message_media(protobuf, 0),
	}
}

// Reports a message kind that whatsmeow (getMediaTypeFromMessage) and Baileys
// (getMediaType) both send with type="media": image, contact, document,
// audio, video, contacts array, sticker, product, list, order, list,
// buttons and native flow responses, at the top level or inside the
// wrappers a message may travel in.
message_media :: proc(src: []u8, depth: int) -> bool {
	if depth > MAX_MESSAGE_NESTING {
		return false
	}

	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return false
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case 3, 4, 7, 8, 9, 13, 26, 30, 36, 38, 39, 43, 48:
			return true

		case 37, 40, 53, 55, 59:
			inner, found := poll_wrapped_message(field.data)
			if !found {
				return false
			}

			return message_media(inner, depth + 1)
		}
	}

	return false
}

// Reports a Message.reactionMessage (46) or encReactionMessage (56), at the
// top level or inside the wrappers a message may travel in.
message_reaction :: proc(src: []u8, depth: int) -> bool {
	if depth > MAX_MESSAGE_NESTING {
		return false
	}

	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return false
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case 46, 56:
			return true

		case 37, 40, 53, 55, 59:
			inner, found := poll_wrapped_message(field.data)
			if !found {
				return false
			}

			return message_reaction(inner, depth + 1)
		}
	}

	return false
}

// Reports a Message.interactiveMessage (45) that holds a nativeFlowMessage
// (6), at the top level or inside the wrappers a message may travel in.
message_native_flow :: proc(src: []u8, depth: int) -> bool {
	if depth > MAX_MESSAGE_NESTING {
		return false
	}

	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return false
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case 45:
			inner_at := 0

			for inner_at < len(field.data) {
				inner, inner_error := protobuf_field_read(field.data, &inner_at)
				if inner_error != .None {
					return false
				}

				if inner.number == 6 && inner.wire_type == 2 {
					return true
				}
			}

			return false

		case 37, 40, 53, 55, 59:
			inner, found := poll_wrapped_message(field.data)
			if !found {
				return false
			}

			return message_native_flow(inner, depth + 1)
		}
	}

	return false
}

stanza_extras_type :: proc(extras: Stanza_Extras) -> string {
	if extras.reaction {
		return "reaction"
	}

	if extras.poll_type != "" {
		return "poll"
	}

	if extras.media {
		return "media"
	}

	return "text"
}

// Writes the meta and biz children after children[:count] and returns the
// new count. The children borrow storage, which must outlive their encoding.
stanza_extras_append :: proc(
	storage: ^Stanza_Extra_Nodes,
	extras: Stanza_Extras,
	children: []Binary_Node,
	count: int,
) -> int {
	n := count

	if extras.poll_type != "" && n < len(children) {
		storage.meta_attrs = {{"polltype", extras.poll_type}}

		children[n] = {
			tag   = "meta",
			attrs = storage.meta_attrs[:],
		}

		n += 1
	}

	if extras.native_flow && n < len(children) {
		storage.native_flow_attrs = {{"v", "9"}, {"name", "mixed"}}

		storage.native_flow[0] = {
			tag   = "native_flow",
			attrs = storage.native_flow_attrs[:],
		}

		storage.interactive_attrs = {{"type", "native_flow"}, {"v", "1"}}

		storage.interactive[0] = {
			tag     = "interactive",
			attrs   = storage.interactive_attrs[:],
			content = storage.native_flow[:],
		}

		children[n] = {
			tag     = "biz",
			content = storage.interactive[:],
		}

		n += 1
	}

	return n
}
