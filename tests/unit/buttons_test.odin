package whatsapp_test

import "core:strings"
import "core:testing"
import "../fixtures/message_transport"
import test_fixtures "../fixtures/client"
import wa "shared:whatsapp"

// A buttonsResponseMessage (43) as WhatsApp's apps send it for a tap: button
// "opt_yes" labelled "Yes", answering message 3EB0MENU.
BUTTON_REPLY_LEGACY :: "\x9a\x02\x04\x0a\x00\x10\x02\xda\x02\x25\x0a\x07\x6f\x70\x74\x5f\x79\x65\x73\x12\x03\x59\x65\x73\x1a\x13\x0a\x08\x33\x45\x42\x30\x4d\x45\x4e\x55\x12\x07\x31\x31\x31\x40\x6c\x69\x64\x20\x01"
// The same reply inside an ephemeralMessage (40) wrapper.
BUTTON_REPLY_WRAPPED :: "\xc2\x02\x31\x0a\x2f\x9a\x02\x04\x0a\x00\x10\x02\xda\x02\x25\x0a\x07\x6f\x70\x74\x5f\x79\x65\x73\x12\x03\x59\x65\x73\x1a\x13\x0a\x08\x33\x45\x42\x30\x4d\x45\x4e\x55\x12\x07\x31\x31\x31\x40\x6c\x69\x64\x20\x01"
// An interactiveResponseMessage (48) labelled "Tacos" whose paramsJson is
// {"title":"x \"y\"","n":[1,{"id":"no"}], "id" : "row_2"}.
BUTTON_REPLY_INTERACTIVE :: "\x82\x03\x6a\x0a\x07\x0a\x05\x54\x61\x63\x6f\x73\x12\x4a\x0a\x0d\x73\x69\x6e\x67\x6c\x65\x5f\x73\x65\x6c\x65\x63\x74\x12\x37\x7b\x22\x74\x69\x74\x6c\x65\x22\x3a\x22\x78\x20\x5c\x22\x79\x5c\x22\x22\x2c\x22\x6e\x22\x3a\x5b\x31\x2c\x7b\x22\x69\x64\x22\x3a\x22\x6e\x6f\x22\x7d\x5d\x2c\x20\x22\x69\x64\x22\x20\x3a\x20\x22\x72\x6f\x77\x5f\x32\x22\x7d\x18\x01\x7a\x13\x0a\x08\x33\x45\x42\x30\x4d\x45\x4e\x55\x12\x07\x31\x31\x31\x40\x6c\x69\x64"
// An interactiveResponseMessage whose ID holds an escape.
BUTTON_REPLY_ESCAPED :: "\x82\x03\x11\x12\x0f\x12\x0d\x7b\x22\x69\x64\x22\x3a\x22\x61\x5c\x5c\x62\x22\x7d"
// An interactiveResponseMessage for a flow, whose paramsJson is
// {"flow_token":"t"} and names no button.
BUTTON_REPLY_FLOW :: "\x82\x03\x1c\x12\x1a\x0a\x04\x66\x6c\x6f\x77\x12\x12\x7b\x22\x66\x6c\x6f\x77\x5f\x74\x6f\x6b\x65\x6e\x22\x3a\x22\x74\x22\x7d"
// A buttonsResponseMessage with a label and no ID.
BUTTON_REPLY_WITHOUT_ID :: "\xda\x02\x05\x12\x03\x59\x65\x73"

BUTTONS_TEST_BUTTONS := [2]wa.Button{{"opt_yes", "Yes"}, {"opt_no", `No "thanks"`}}

@(test)
buttons_message_encodes_the_text_and_quick_reply_buttons :: proc(t: ^testing.T) {
	message := wa.Buttons_Message {
		text    = "Lunch?",
		buttons = BUTTONS_TEST_BUTTONS[:],
	}

	required, measured := wa.buttons_message_encode(nil, message)
	testing.expect_value(t, measured.kind, wa.Buttons_Error_Kind.Destination_Undersized)
	storage: [512]u8
	n, e := wa.buttons_message_encode(storage[:], message)
	testing.expect_value(t, e.kind, wa.Buttons_Error_Kind.None)
	testing.expect_value(t, n, required)

	info, info_count := poll_field(storage[:n], 35)
	testing.expect_value(t, info_count, 1)
	testing.expect_value(t, cast(string)info.data, "\x0a\x00\x10\x02")
	interactive, interactive_count := poll_field(storage[:n], 45)
	testing.expect_value(t, interactive_count, 1)
	body, _ := poll_field(interactive.data, 2)
	text, _ := poll_field(body.data, 1)
	testing.expect_value(t, cast(string)text.data, "Lunch?")
	_, context_count := poll_field(interactive.data, 15)
	testing.expect_value(t, context_count, 0)

	flow, _ := poll_field(interactive.data, 6)
	last, button_count := poll_field(flow.data, 1)
	testing.expect_value(t, button_count, 2)
	name, _ := poll_field(last.data, 1)
	params, _ := poll_field(last.data, 2)
	testing.expect_value(t, cast(string)name.data, "quick_reply")
	testing.expect_value(
		t,
		cast(string)params.data,
		`{"id":"opt_no","display_text":"No \"thanks\""}`,
	)

	testing.expect(t, wa.message_stanza_extras(storage[:n]).native_flow)
}

@(test)
buttons_message_rejects_buttons_it_cannot_send :: proc(t: ^testing.T) {
	too_many: [wa.MAX_BUTTONS + 1]wa.Button
	ids := "abcdefghijklmnop"
	for &button, i in too_many {
		button = {ids[i:i + 1], "x"}
	}

	long_id := strings.repeat("i", wa.MAX_BUTTON_ID_SIZE + 1)
	defer delete(long_id)

	long_label := strings.repeat("l", wa.MAX_BUTTON_LABEL_SIZE + 1)
	defer delete(long_label)

	for row in ([]struct {
			text:    string,
			buttons: []wa.Button,
			kind:    wa.Buttons_Error_Kind,
		} {
			{"", {{"a", "A"}}, .Invalid_Buttons},
			{"Q", {}, .Invalid_Buttons},
			{"Q", too_many[:], .Invalid_Buttons},
			{"Q", {{"", "A"}}, .Invalid_Buttons},
			{"Q", {{"a", ""}}, .Invalid_Buttons},
			{"Q", {{long_id, "A"}}, .Invalid_Buttons},
			{"Q", {{"a", long_label}}, .Invalid_Buttons},
			{"Q", {{`a"b`, "A"}}, .Invalid_Buttons},
			{"Q", {{`a\b`, "A"}}, .Invalid_Buttons},
			{"Q", {{"a/b", "A"}}, .Invalid_Buttons},
			{"Q", {{"a b", "A"}}, .Invalid_Buttons},
			{"Q", {{"é", "A"}}, .Invalid_Buttons},
			{"Q", {{"menu-1:opt_2.x", "A"}}, .None},
			{"Q", {{"a", "A\nB"}}, .Invalid_Buttons},
			{"Q", {{"a", "A"}, {"a", "B"}}, .Invalid_Buttons},
			{"Q", {{"a", "\xff"}}, .Invalid_UTF8},
			{"Q", too_many[:wa.MAX_BUTTONS], .None},
		}) {
		e := wa.buttons_message_validate({text = row.text, buttons = row.buttons})
		testing.expect_value(t, e.kind, row.kind)
	}
}

@(test)
buttons_message_quotes_the_command_it_answers :: proc(t: ^testing.T) {
	command := wa.Socket_Message {
		group       = "123@g.us",
		participant = "222:4@s.whatsapp.net",
		id          = "3EB0COMMAND",
		protobuf    = transmute([]u8)string("\x0a\x08/options"),
	}

	participant, chat: [wa.MAX_BARE_JID_SIZE]u8
	quote, ok := wa.message_quote_context(participant[:], chat[:], &command)
	testing.expect(t, ok)
	storage: [512]u8
	n, e := wa.buttons_message_encode(
		storage[:],
		{text = "Lunch?", buttons = BUTTONS_TEST_BUTTONS[:], context_info = quote, has_context = true},
	)
	testing.expect_value(t, e.kind, wa.Buttons_Error_Kind.None)

	interactive, _ := poll_field(storage[:n], 45)
	info, info_count := poll_field(interactive.data, 15)
	testing.expect_value(t, info_count, 1)
	stanza_id, _ := poll_field(info.data, 1)
	sender, _ := poll_field(info.data, 2)
	quoted, _ := poll_field(info.data, 3)
	remote, _ := poll_field(info.data, 4)
	testing.expect_value(t, cast(string)stanza_id.data, "3EB0COMMAND")
	testing.expect_value(t, cast(string)sender.data, "222@s.whatsapp.net")
	testing.expect_value(t, cast(string)quoted.data, "\x0a\x08/options")
	testing.expect_value(t, cast(string)remote.data, "123@g.us")

	// A private quote names the other person as its chat, so a reply sent
	// into a group still points at it.
	private_command := wa.Socket_Message {
		participant = "222:4@s.whatsapp.net",
		id          = "3EB0PRIVATE",
	}

	private_quote, private_ok := wa.message_quote_context(participant[:], chat[:], &private_command)
	testing.expect(t, private_ok)
	testing.expect_value(t, private_quote.remote_jid, "222@s.whatsapp.net")

	private_command.from_me = true
	private_command.recipient = "333:2@s.whatsapp.net"
	own_quote, own_ok := wa.message_quote_context(participant[:], chat[:], &private_command)
	testing.expect(t, own_ok)
	testing.expect_value(t, own_quote.remote_jid, "333@s.whatsapp.net")
}

@(test)
button_reply_decodes_both_reply_forms :: proc(t: ^testing.T) {
	for payload in ([]string{BUTTON_REPLY_LEGACY, BUTTON_REPLY_WRAPPED}) {
		reply, e := wa.button_reply_decode(transmute([]u8)payload)
		testing.expect_value(t, e.kind, wa.Buttons_Error_Kind.None)
		testing.expect_value(t, reply, wa.Button_Reply{"opt_yes", "Yes", "3EB0MENU"})
	}

	reply, e := wa.button_reply_decode(transmute([]u8)string(BUTTON_REPLY_INTERACTIVE))
	testing.expect_value(t, e.kind, wa.Buttons_Error_Kind.None)
	testing.expect_value(t, reply, wa.Button_Reply{"row_2", "Tacos", "3EB0MENU"})

	for row in ([]struct {
			payload: string,
			kind:    wa.Buttons_Error_Kind,
		} {
			{"\x0a\x02hi", .Not_A_Button_Reply},
			{"", .Not_A_Button_Reply},
			{BUTTON_REPLY_ESCAPED, .Not_A_Button_Reply},
			{BUTTON_REPLY_FLOW, .Not_A_Button_Reply},
			{BUTTON_REPLY_WITHOUT_ID, .Invalid_Reply},
			{"\xda\x02\x05\x0a", .Invalid_Protobuf},
		}) {
		_, kind := wa.button_reply_decode(transmute([]u8)row.payload)
		testing.expect_value(t, kind.kind, row.kind)
	}

	for text in ([]string{"", "[]", "{", `{"id"}`, `{"id":7}`, `{"id":""}`, `{"a":"b"`, `{"a":{"id":"x"}}`, `{"id":"a/b"}`}) {
		_, found := wa.button_reply_json_id(text)
		testing.expect(t, !found)
	}
}

@(test)
button_reply_read_filters_the_target_and_the_respondent :: proc(t: ^testing.T) {
	store: wa.State_Store
	identity: [32]u8
	identity[0] = 1
	assert(wa.state_store_init(&store, identity).kind == .None)
	defer wa.state_store_clear(&store)

	socket := wa.Socket {
		store = &store,
	}

	message := wa.Socket_Message {
		group       = "123@g.us",
		participant = "222:4@s.whatsapp.net",
		protobuf    = transmute([]u8)string(BUTTON_REPLY_LEGACY),
	}

	reply, accepted, error := wa.socket_button_reply_read(&socket, &message)
	testing.expect(t, accepted && error.kind == .None)
	testing.expect_value(t, reply.id, "opt_yes")

	_, accepted, error = wa.socket_button_reply_read(
		&socket,
		&message,
		target_id = "3EB0MENU",
		respondent = "222@s.whatsapp.net",
	)
	testing.expect(t, accepted && error.kind == .None)

	_, accepted, error = wa.socket_button_reply_read(&socket, &message, target_id = "3EB0OTHER")
	testing.expect(t, !accepted && error.kind == .None)

	_, accepted, error = wa.socket_button_reply_read(
		&socket,
		&message,
		respondent = "333@s.whatsapp.net",
	)
	testing.expect(t, !accepted && error.kind == .None)

	text := wa.Socket_Message {
		participant = "222:4@s.whatsapp.net",
		protobuf    = transmute([]u8)string("\x0a\x02hi"),
	}

	_, accepted, error = wa.socket_button_reply_read(&socket, &text)
	testing.expect(t, !accepted && error.kind == .None)

	broken := wa.Socket_Message {
		participant = "222:4@s.whatsapp.net",
		protobuf    = transmute([]u8)string(BUTTON_REPLY_WITHOUT_ID),
	}

	_, accepted, error = wa.socket_button_reply_read(&socket, &broken)
	testing.expect(t, !accepted)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.Buttons_Message_Failed)
	testing.expect_value(t, error.buttons.kind, wa.Buttons_Error_Kind.Invalid_Reply)
}

@(test)
buttons_private_send_commits_a_stanza_with_the_biz_child :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	message_id := "private-buttons-1"
	group_partial_session_install(&fixture.store, jid)
	probe := Private_Text_Probe {
		store = &fixture.store,
		id    = message_id,
	}

	test_fixtures.send_id_wire_connect(&fixture.socket, &probe.inner)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	fixture.socket.websocket.data = &probe
	fixture.socket.websocket.write = message_transport.writer(private_text_probe_send)
	command := wa.Socket_Message {
		group       = "123@g.us",
		participant = "222:1@s.whatsapp.net",
		id          = "3EB0COMMAND",
		protobuf    = transmute([]u8)string("\x0a\x08/options"),
	}

	id, error := wa.socket_send_buttons(
		&fixture.socket,
		jid,
		"Lunch?",
		BUTTONS_TEST_BUTTONS[:],
		quote = &command,
		message_id = message_id,
	)
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, id, message_id)
	testing.expect(t, probe.ready)

	stored, found := wa.state_store_get(&fixture.store, .Outbound_Message, message_id)
	testing.expect(t, found)
	document, decode_error := wa.binary_node_decode(stored)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "text")
	native_flow_biz_expect(t, document.root)
}

@(test)
buttons_send_rejects_invalid_buttons_before_touching_the_store :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	id, error := wa.socket_send_buttons(&fixture.socket, "222:1@s.whatsapp.net", "Lunch?", {})
	testing.expect_value(t, id, "")
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.Invalid_Config)
	testing.expect_value(t, error.buttons.kind, wa.Buttons_Error_Kind.Invalid_Buttons)
}
