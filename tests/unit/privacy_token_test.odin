package whatsapp_test

import "core:bytes"
import "core:testing"
import "core:time"
import test_fixtures "../fixtures/client"
import wa "shared:whatsapp"

privacy_token_notification :: proc(attrs: []wa.Binary_Node_Attribute, tokens: []wa.Binary_Node) -> wa.Binary_Node {
	children := make([]wa.Binary_Node, 1, context.temp_allocator)
	children[0] = {tag = "tokens", content = tokens}
	return {tag = "notification", attrs = attrs, content = children}
}

privacy_token_record :: proc(store: ^wa.State_Store, name: string) -> (wa.Privacy_Token, bool) {
	data, found := wa.state_store_get(store, .Privacy_Token, name)
	if !found {
		return {}, false
	}

	return wa.privacy_token_decode(data)
}

// A privacy_token notification stores trusted_contact tokens under the
// sender's LID, ignores other token types and never replaces a newer token.
@(test)
privacy_token_notification_stores_the_contact_token :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	now := time.to_unix_seconds(time.now())
	mapping := "15550001@lid"
	assert(wa.state_store_set(&fixture.store, .LID_Mapping, "pn:15550001@s.whatsapp.net", transmute([]u8)mapping).kind == .None)
	first := []wa.Binary_Node {
		{tag = "token", attrs = {{"type", "other"}, {"t", "1700000001"}}, content = []u8{9}},
		{tag = "token", attrs = {{"type", "trusted_contact"}, {"t", "1700000000"}}, content = []u8{1, 2, 3}},
	}

	node := privacy_token_notification({{"from", "15550001@s.whatsapp.net"}, {"type", "privacy_token"}, {"id", "p1"}}, first)
	testing.expect_value(t, wa.socket_privacy_token_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
	record, found := privacy_token_record(&fixture.store, "15550001@lid")
	testing.expect(t, found && record.timestamp == 1700000000 && bytes.equal(record.token, []u8{1, 2, 3}))
	_, pn_keyed := wa.state_store_get(&fixture.store, .Privacy_Token, "15550001@s.whatsapp.net")
	testing.expect(t, !pn_keyed)

	older := []wa.Binary_Node{{tag = "token", attrs = {{"type", "trusted_contact"}, {"t", "1600000000"}}, content = []u8{7}}}
	node = privacy_token_notification({{"from", "15550001@s.whatsapp.net"}, {"type", "privacy_token"}, {"id", "p2"}}, older)
	testing.expect_value(t, wa.socket_privacy_token_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
	record, found = privacy_token_record(&fixture.store, "15550001@lid")
	testing.expect(t, found && bytes.equal(record.token, []u8{1, 2, 3}))

	// An expired token is stored but not sent.
	testing.expect(t, wa.privacy_token_for_send(&fixture.store, "15550001@s.whatsapp.net", now) == nil)
	fresh := []wa.Binary_Node{{tag = "token", attrs = {{"type", "trusted_contact"}, {"t", "9999999999"}}, content = []u8{4, 5}}}
	node = privacy_token_notification(
		{{"from", "15550002@s.whatsapp.net"}, {"sender_lid", "15550002@lid"}, {"type", "privacy_token"}, {"id", "p3"}},
		fresh,
	)
	testing.expect_value(t, wa.socket_privacy_token_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
	record, found = privacy_token_record(&fixture.store, "15550002@lid")
	testing.expect(t, found && bytes.equal(record.token, []u8{4, 5}))
	testing.expect(t, bytes.equal(wa.privacy_token_for_send(&fixture.store, "15550002@lid", now), []u8{4, 5}))

	for chat in ([]string{"0@s.whatsapp.net", "13135550002@s.whatsapp.net"}) {
		testing.expect(t, !wa.privacy_token_chat_eligible(chat))
	}
}

// A one-to-one send carries the contact's unexpired token and then issues this
// account's own token once per seven-day bucket. Sends to this account carry
// none.
@(test)
privacy_token_rides_on_private_sends_and_is_issued_once_per_bucket :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	own := "15559999@s.whatsapp.net"
	copy(fixture.auth.account.jid[:], own)
	fixture.auth.account.jid_size = len(own)
	now := time.to_unix_seconds(time.now())
	storage: [64]u8
	encoded, _ := wa.privacy_token_encode(storage[:], {timestamp = now, token = []u8{8, 9}})
	assert(wa.state_store_set(&fixture.store, .Privacy_Token, "222@s.whatsapp.net", encoded).kind == .None)

	for jid in ([]string{"222:1@s.whatsapp.net", "15559999:2@s.whatsapp.net"}) {
		group_partial_session_install(&fixture.store, jid)
		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&fixture.socket, &wire)
		defer wa.frame_transport_clear(&fixture.socket.client.frames)

		id, error := wa.socket_send_private_text(&fixture.socket, jid, "hello")
		defer delete(id)

		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
		stored, _ := wa.state_store_get(&fixture.store, .Outbound_Message, id)
		document, decode_error := wa.binary_node_decode(stored)
		testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
		defer wa.binary_document_destroy(&document)

		token := wa.node_child(document.root, "tctoken")
		if jid == "222:1@s.whatsapp.net" {
			testing.expect(t, token != nil)
			if token != nil {
				content, _ := token.content.([]u8)
				testing.expect(t, bytes.equal(content, []u8{8, 9}))
			}

			record, _ := privacy_token_record(&fixture.store, "222@s.whatsapp.net")
			testing.expect_value(t, record.sender_timestamp, now)
			testing.expect(t, bytes.equal(record.token, []u8{8, 9}))
		} else {
			testing.expect(t, token == nil)
			_, issued := wa.state_store_get(&fixture.store, .Privacy_Token, "15559999@s.whatsapp.net")
			testing.expect(t, !issued)
		}
	}

	// Same bucket: nothing is written and the record is unchanged.
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&fixture.socket, &wire)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	testing.expect_value(t, wa.socket_privacy_token_issue(&fixture.socket, "222@s.whatsapp.net", now + 1).kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, wire.used, 0)

	// Next bucket: one privacy iq naming the contact.
	fixture.socket.client.noise.write_counter = 0
	later := now + wa.PRIVACY_TOKEN_BUCKET
	testing.expect_value(t, wa.socket_privacy_token_issue(&fixture.socket, "222:1@s.whatsapp.net", later).kind, wa.Socket_Error_Kind.None)
	plain: [512]u8
	document, decode := wa.binary_node_decode(transmute([]u8)test_fixtures.send_id_wire_plain(&wire, plain[:]))
	testing.expect_value(t, decode.kind, wa.Binary_Node_Error_Kind.None)
	defer wa.binary_document_destroy(&document)

	xmlns, _ := wa.node_attr(document.root, "xmlns")
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect(t, document.root.tag == "iq" && xmlns == "privacy" && kind == "set")
	tokens := wa.node_child(document.root, "tokens")
	testing.expect(t, tokens != nil)
	if tokens != nil {
		token := wa.node_child(tokens^, "token")
		testing.expect(t, token != nil)
		if token != nil {
			target, _ := wa.node_attr(token^, "jid")
			token_type, _ := wa.node_attr(token^, "type")
			testing.expect_value(t, target, "222@s.whatsapp.net")
			testing.expect_value(t, token_type, "trusted_contact")
		}
	}

	record, _ := privacy_token_record(&fixture.store, "222@s.whatsapp.net")
	testing.expect_value(t, record.sender_timestamp, later)
}
