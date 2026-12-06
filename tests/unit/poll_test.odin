package whatsapp_test

import "core:bytes"
import "core:encoding/hex"
import "core:testing"
import "../fixtures/message_transport"
import test_fixtures "../fixtures/client"
import wa "shared:whatsapp"

// Generated outside this library from Baileys' HMAC formulation of the vote
// key: secret 00..1f, poll 3EB0POLLTEST01 sent by 111@s.whatsapp.net, voter
// 222@s.whatsapp.net choosing "Blue", IV a0..ab.
POLL_VOTE_VECTOR :: "9203730a260a1231313140732e77686174736170702e6e657410001a0e33454230504f4c4c54455354303112420a32fa4f56e1b3f219295070ebdcb284d015b496afcaeca9185f6908e3a396eceab40ed3623f2044182c0098038bd6785a76dbae120ca0a1a2a3a4a5a6a7a8a9aaab2080d095ffbc31"
POLL_VECTOR_ID :: "3EB0POLLTEST01"
POLL_VECTOR_OPTIONS := [3]string{"Red", "Blue", "Green"}

poll_vector_poll :: proc() -> wa.Poll_Message {
	poll := wa.Poll_Message {
		name             = "Colour?",
		options          = POLL_VECTOR_OPTIONS[:],
		selectable_count = 1,
	}

	for &b, i in poll.secret {
		b = cast(u8)i
	}

	return poll
}

poll_field :: proc(src: []u8, number: u32) -> (wa.Protobuf_Field, int) {
	found: wa.Protobuf_Field
	count := 0
	at := 0

	for at < len(src) {
		field, e := wa.protobuf_field_read(src, &at)
		assert(e == .None)
		if field.number == number {
			found = field
			count += 1
		}
	}

	return found, count
}

@(test)
poll_message_encodes_the_question_options_and_secret :: proc(t: ^testing.T) {
	poll := poll_vector_poll()
	buffer: [1024]u8
	n, e := wa.poll_message_encode(buffer[:], poll)
	testing.expect_value(t, e.kind, wa.Poll_Error_Kind.None)
	encoded := buffer[:n]
	testing.expect_value(t, wa.message_poll_type(encoded), "creation")

	context_info, context_count := poll_field(encoded, 35)
	testing.expect_value(t, context_count, 1)
	secret, secret_count := poll_field(context_info.data, 3)
	testing.expect_value(t, secret_count, 1)
	testing.expect(t, bytes.equal(secret.data, poll.secret[:]))

	creation, creation_count := poll_field(encoded, 49)
	testing.expect_value(t, creation_count, 1)
	name, _ := poll_field(creation.data, 2)
	testing.expect_value(t, string(name.data), "Colour?")
	_, option_count := poll_field(creation.data, 3)
	testing.expect_value(t, option_count, 3)
	selectable, _ := poll_field(creation.data, 4)
	testing.expect_value(t, selectable.value, u64(1))

	// The receive decoder treats a poll as an opaque payload, not a text.
	parsed, parse_error := wa.text_message_decode(encoded)
	testing.expect_value(t, parse_error, wa.Message_Error.None)
	testing.expect_value(t, parsed.kind, wa.Text_Message_Kind.None)

	small: [16]u8
	_, undersized := wa.poll_message_encode(small[:], poll)
	testing.expect_value(t, undersized.kind, wa.Poll_Error_Kind.Destination_Undersized)
}

@(test)
poll_message_rejects_polls_whatsapp_cannot_show :: proc(t: ^testing.T) {
	thirteen := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"}

	rows := []wa.Poll_Message {
		{name = "", options = []string{"a", "b"}},
		{name = "q", options = []string{"a"}},
		{name = "q", options = thirteen},
		{name = "q", options = []string{"a", "a"}},
		{name = "q", options = []string{"a", ""}},
		{name = "q", options = []string{"a", "b"}, selectable_count = 3},
	}

	for row in rows {
		buffer: [256]u8
		_, e := wa.poll_message_encode(buffer[:], row)
		testing.expect_value(t, e.kind, wa.Poll_Error_Kind.Invalid_Poll)
	}

	any_number := wa.Poll_Message {
		name    = "q",
		options = thirteen[:12],
	}

	buffer: [512]u8
	_, e := wa.poll_message_encode(buffer[:], any_number)
	testing.expect_value(t, e.kind, wa.Poll_Error_Kind.None)
}

@(test)
poll_vote_decrypts_an_independently_encrypted_vote :: proc(t: ^testing.T) {
	message, decode_hex := hex.decode(transmute([]u8)string(POLL_VOTE_VECTOR))
	assert(decode_hex == nil)
	defer delete(message)

	testing.expect_value(t, wa.message_poll_type(message), "vote")
	testing.expect_value(t, wa.message_poll_type(transmute([]u8)string("\x0a\x02hi")), "")

	vote, decode_error := wa.poll_vote_decode(message)
	testing.expect_value(t, decode_error.kind, wa.Poll_Error_Kind.None)
	testing.expect_value(t, vote.key.id, POLL_VECTOR_ID)
	testing.expect_value(t, vote.key.remote_jid, "111@s.whatsapp.net")
	testing.expect_value(t, vote.sender_timestamp_ms, i64(1700000000000))

	poll := poll_vector_poll()
	choices, e := wa.poll_vote_decrypt(
		vote,
		poll,
		POLL_VECTOR_ID,
		"111@s.whatsapp.net",
		"222@s.whatsapp.net",
	)
	testing.expect_value(t, e.kind, wa.Poll_Error_Kind.None)
	testing.expect_value(t, choices, wa.Poll_Choices{1})

	_, wrong_voter := wa.poll_vote_decrypt(
		vote,
		poll,
		POLL_VECTOR_ID,
		"111@s.whatsapp.net",
		"333@s.whatsapp.net",
	)
	testing.expect_value(t, wrong_voter.kind, wa.Poll_Error_Kind.Authentication_Failed)

	_, wrong_poll := wa.poll_vote_decrypt(
		vote,
		poll,
		"3EB0OTHER",
		"111@s.whatsapp.net",
		"222@s.whatsapp.net",
	)
	testing.expect_value(t, wrong_poll.kind, wa.Poll_Error_Kind.Wrong_Poll)

	// "Blue" is not one of these options, so the vote names nothing offered.
	other := poll
	other.options = []string{"Red", "Green"}

	_, unknown := wa.poll_vote_decrypt(
		vote,
		other,
		POLL_VECTOR_ID,
		"111@s.whatsapp.net",
		"222@s.whatsapp.net",
	)
	testing.expect_value(t, unknown.kind, wa.Poll_Error_Kind.Invalid_Vote)

	tampered := bytes.clone(message)
	defer delete(tampered)

	tampered[len(tampered) - 30] ~= 1
	tampered_vote, _ := wa.poll_vote_decode(tampered)
	_, forged := wa.poll_vote_decrypt(
		tampered_vote,
		poll,
		POLL_VECTOR_ID,
		"111@s.whatsapp.net",
		"222@s.whatsapp.net",
	)
	testing.expect_value(t, forged.kind, wa.Poll_Error_Kind.Authentication_Failed)

	_, not_vote := wa.poll_vote_decode(transmute([]u8)string("\x0a\x02hi"))
	testing.expect_value(t, not_vote.kind, wa.Poll_Error_Kind.Not_A_Poll_Vote)
}

@(test)
poll_vote_read_tries_the_voter_alias_and_filters_the_respondent :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	own := "111:4@s.whatsapp.net"
	fixture.auth.account.jid_size = copy(fixture.auth.account.jid[:], own)

	message, decode_hex := hex.decode(transmute([]u8)string(POLL_VOTE_VECTOR))
	assert(decode_hex == nil)
	defer delete(message)

	received := wa.Socket_Message {
		participant = "222:9@s.whatsapp.net",
		protobuf    = message,
	}

	poll := poll_vector_poll()
	choices, accepted, e := wa.socket_poll_vote_read(&fixture.socket, &received, poll, POLL_VECTOR_ID)
	testing.expect_value(t, e.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, accepted)
	testing.expect_value(t, choices, wa.Poll_Choices{1})

	// The person who ran the command, on another device, is accepted.
	choices, accepted, e = wa.socket_poll_vote_read(
		&fixture.socket,
		&received,
		poll,
		POLL_VECTOR_ID,
		respondent = "222@s.whatsapp.net",
	)
	testing.expect(t, accepted && e.kind == .None && choices == {1})

	// Anyone else is skipped before decryption, without an error.
	choices, accepted, e = wa.socket_poll_vote_read(
		&fixture.socket,
		&received,
		poll,
		POLL_VECTOR_ID,
		respondent = "333@s.whatsapp.net",
	)
	testing.expect(t, !accepted && e.kind == .None && choices == {})

	// A vote on another poll and a message that is not a vote are skipped.
	_, accepted, e = wa.socket_poll_vote_read(&fixture.socket, &received, poll, "3EB0OTHER")
	testing.expect(t, !accepted && e.kind == .None)
	text := wa.Socket_Message {
		participant = "222:9@s.whatsapp.net",
		protobuf    = transmute([]u8)string("\x0a\x02hi"),
	}

	_, accepted, e = wa.socket_poll_vote_read(&fixture.socket, &text, poll, POLL_VECTOR_ID)
	testing.expect(t, !accepted && e.kind == .None)

	// A malformed vote on another poll is skipped too: a 16-byte payload
	// with a 13-byte IV, keyed to 3EB0OTHER.
	malformed := wa.Socket_Message {
		participant = "222:9@s.whatsapp.net",
		protobuf    = transmute([]u8)string("\x92\x03\x30\x0a\x0b\x1a\x09\x33\x45\x42\x30\x4f\x54\x48\x45\x52\x12\x21\x0a\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x0d\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
	}

	_, accepted, e = wa.socket_poll_vote_read(&fixture.socket, &malformed, poll, POLL_VECTOR_ID)
	testing.expect(t, !accepted && e.kind == .None)

	// The vote arrives from the voter's LID, but their client keyed it to
	// the phone number recorded for that LID.
	assert(
		wa.state_store_set(&fixture.store, .LID_Mapping, "lid:999@lid", transmute([]u8)string("222@s.whatsapp.net")).kind ==
		.None,
	)

	received.participant = "999:2@lid"
	choices, accepted, e = wa.socket_poll_vote_read(
		&fixture.socket,
		&received,
		poll,
		POLL_VECTOR_ID,
		respondent = "999@lid",
	)
	testing.expect_value(t, e.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, accepted)
	testing.expect_value(t, choices, wa.Poll_Choices{1})

	received.participant = "555@s.whatsapp.net"
	_, accepted, e = wa.socket_poll_vote_read(&fixture.socket, &received, poll, POLL_VECTOR_ID)
	testing.expect(t, !accepted)
	testing.expect_value(t, e.kind, wa.Socket_Error_Kind.Poll_Message_Failed)
	testing.expect_value(t, e.poll.kind, wa.Poll_Error_Kind.Authentication_Failed)
}

@(test)
poll_message_quotes_the_command_it_answers :: proc(t: ^testing.T) {
	poll := poll_vector_poll()
	poll.has_context = true
	poll.context_info = {
		stanza_id          = "3EB0COMMAND",
		participant        = "222@s.whatsapp.net",
		quoted_message     = transmute([]u8)string("\x0a\x08/options"),
		remote_jid         = "123@g.us",
		has_stanza_id      = true,
		has_participant    = true,
		has_quoted_message = true,
		has_remote_jid     = true,
	}

	buffer: [1024]u8
	n, e := wa.poll_message_encode(buffer[:], poll)
	testing.expect_value(t, e.kind, wa.Poll_Error_Kind.None)
	creation, _ := poll_field(buffer[:n], 49)
	context_info, count := poll_field(creation.data, 5)
	testing.expect_value(t, count, 1)
	stanza, _ := poll_field(context_info.data, 1)
	participant, _ := poll_field(context_info.data, 2)
	quoted, _ := poll_field(context_info.data, 3)
	remote, _ := poll_field(context_info.data, 4)
	testing.expect_value(t, string(stanza.data), "3EB0COMMAND")
	testing.expect_value(t, string(participant.data), "222@s.whatsapp.net")
	testing.expect_value(t, string(quoted.data), "\x0a\x08/options")
	testing.expect_value(t, string(remote.data), "123@g.us")

	// A quote that does not parse is refused instead of being sent.
	poll.context_info.quoted_message = transmute([]u8)string("\x0a\x08/opt")
	_, invalid := wa.poll_message_encode(buffer[:], poll)
	testing.expect_value(t, invalid.kind, wa.Poll_Error_Kind.Invalid_Protobuf)
}

@(test)
poll_group_stanza_carries_the_poll_type_and_meta :: proc(t: ^testing.T) {
	cipher := []u8{1, 2, 3}

	for row in ([]struct {
			poll_type, kind: string,
			identity:        bool,
		}{{"", "text", false}, {"creation", "poll", false}, {"creation", "poll", true}}) {
		identity := []u8{9}

		wire, e := wa.socket_group_stanza_wire(
			"123@g.us",
			"lid",
			"",
			"3EB0GROUPPOLL",
			cipher,
			identity,
			nil,
			row.identity,
			{poll_type = row.poll_type},
		)
		defer delete(wire)

		testing.expect_value(t, e.kind, wa.Socket_Error_Kind.None)
		document, decode_error := wa.binary_node_decode(wire)
		defer wa.binary_document_destroy(&document)

		testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
		kind, _ := wa.node_attr(document.root, "type")
		testing.expect_value(t, kind, row.kind)
		testing.expect_value(t, wa.node_child(document.root, "device-identity") != nil, row.identity)
		meta := wa.node_child(document.root, "meta")
		testing.expect_value(t, meta != nil, row.poll_type != "")
		if meta != nil {
			poll_type, _ := wa.node_attr(meta^, "polltype")
			testing.expect_value(t, poll_type, "creation")
		}
	}
}

@(test)
poll_private_send_commits_a_poll_stanza :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	message_id := "private-poll-1"
	group_partial_session_install(&fixture.store, jid)
	probe := Private_Text_Probe {
		store = &fixture.store,
		id = message_id,
	}

	test_fixtures.send_id_wire_connect(&fixture.socket, &probe.inner)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	fixture.socket.websocket.data = &probe
	fixture.socket.websocket.write = message_transport.writer(private_text_probe_send)
	// A group command answered privately quotes the group message.
	command := wa.Socket_Message {
		group       = "123@g.us",
		participant = "222:1@s.whatsapp.net",
		id          = "3EB0COMMAND",
		protobuf    = transmute([]u8)string("\x0a\x08/options"),
	}

	id, secret, error := wa.socket_send_poll(
		&fixture.socket,
		jid,
		"Lunch?",
		[]string{"Pizza", "Sushi"},
		quote = &command,
		message_id = message_id,
	)
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, id, message_id)
	testing.expect(t, probe.ready)
	testing.expect(t, secret != [wa.POLL_SECRET_SIZE]u8{})

	stored, found := wa.state_store_get(&fixture.store, .Outbound_Message, message_id)
	testing.expect(t, found)
	document, decode_error := wa.binary_node_decode(stored)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "poll")
	meta := wa.node_child(document.root, "meta")
	testing.expect(t, meta != nil)
	if meta != nil {
		poll_type, _ := wa.node_attr(meta^, "polltype")
		testing.expect_value(t, poll_type, "creation")
	}

	testing.expect(t, wa.node_child(document.root, "enc") != nil)

	// Sending again under the pending ID would carry a different secret.
	again, _, again_error := wa.socket_send_poll(
		&fixture.socket,
		jid,
		"Lunch?",
		[]string{"Pizza", "Sushi"},
		message_id = message_id,
	)
	testing.expect_value(t, again, "")
	testing.expect_value(t, again_error.kind, wa.Socket_Error_Kind.Invalid_Config)
}

@(test)
poll_send_rejects_an_invalid_poll_before_touching_the_store :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	revision := fixture.store.revision
	id, _, error := wa.socket_send_poll(&fixture.socket, "222:1@s.whatsapp.net", "Lunch?", []string{"Pizza"})
	delete(id)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.Invalid_Config)
	testing.expect_value(t, error.poll.kind, wa.Poll_Error_Kind.Invalid_Poll)
	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, fixture.socket.sequence, u64(0))
}
