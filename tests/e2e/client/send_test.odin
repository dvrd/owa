package whatsapp_test

import test_fixtures "../../fixtures/client"
import "core:bytes"
import "core:mem"
import "core:strings"
import "core:testing"
import wa "shared:whatsapp"

@(test)
send_id_successful_pending_replay_preserves_exact_inner_packet :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	wire: test_fixtures.Send_Id_Wire
	socket := &fixture.socket
	test_fixtures.send_id_wire_connect(socket, &wire)
	defer wa.frame_transport_clear(&socket.client.frames)

	revision := fixture.store.revision
	id, error := wa.socket_send_group(
		socket,
		"123@g.us",
		transmute([]u8)string("original content"),
		message_id = "stable-id",
	)
	defer delete(id)

	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, id, "stable-id")
	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, socket.sequence, u64(0))
	plain: [1024]u8
	testing.expect_value(t, test_fixtures.send_id_wire_plain(&wire, plain[:]), "original wire")
}

@(test)
send_id_targeted_retry_bypasses_pending_replay_without_changing_intent :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	id, handled, error := wa.socket_group_existing_send(
		&fixture.socket,
		"123@g.us",
		"",
		"stable-id",
		"222:1@s.whatsapp.net",
		transmute([]u8)string("original content"),
	)
	defer delete(id)

	testing.expect(t, !handled)
	testing.expect_value(t, error.kind, .None)
	_, conflict, conflict_error := wa.socket_group_existing_send(
		&fixture.socket,
		"123@g.us",
		"",
		"stable-id",
		"222:1@s.whatsapp.net",
		transmute([]u8)string("changed content"),
	)
	testing.expect(t, conflict)
	testing.expect_value(t, conflict_error.kind, .Invalid_Config)
}

@(test)
group_send_recipient_allocation_failure_stops_before_message_commit :: proc(t: ^testing.T) {
	Device_List_Fault :: struct {
		backing:  mem.Allocator,
		rejected: bool,
	}

	fail_device_list_growth :: proc(
		data: rawptr,
		mode: mem.Allocator_Mode,
		size, alignment: int,
		old: rawptr,
		old_size: int,
		loc := #caller_location,
	) -> ([]u8, mem.Allocator_Error) {
		fault := cast(^Device_List_Fault)data
		growing :: bit_set[mem.Allocator_Mode]{.Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed}

		// JID bytes have byte alignment. The recipient vector needs string alignment.
		if !fault.rejected && loc.procedure == "socket_group_devices_append" &&
		   alignment == align_of(string) && mode in growing {
			fault.rejected = true
			return nil, .Out_Of_Memory
		}

		return fault.backing.procedure(fault.backing.data, mode, size, alignment, old, old_size, loc)
	}

	peer := send_peer_new()
	defer send_peer_destroy(peer)

	testing.expect_value(t, wa.state_store_save(&peer.store, peer.path).kind, .None)
	message_id :: "recipient-allocation-failure"
	fault := Device_List_Fault{backing = context.allocator}

	context.allocator = {procedure = fail_device_list_growth, data = &fault}

	id, err := wa.socket_send_text(&peer.socket, "123@g.us", "hello", message_id = message_id)
	defer delete(id)

	context.allocator = fault.backing
	testing.expect(t, fault.rejected)
	testing.expect_value(t, err.kind, .Allocation_Failed)
	testing.expect_value(t, err.allocation, .Out_Of_Memory)
	testing.expect_value(t, id, "")
	testing.expect_value(t, peer.metadata_queries, 1)
	testing.expect_value(t, peer.device_queries, 1)
	testing.expect_value(t, peer.key_queries, 0)
	testing.expect_value(t, len(peer.raw), 0)
	testing.expect(t, !peer.failed)

	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	testing.expect_value(t, wa.state_store_load(&reopened, peer.path, peer.store.identity).kind, .None)
	for store in ([]^wa.State_Store{&peer.store, &reopened}) {
		_, pending := wa.state_store_get(store, .Outbound_Message, message_id)
		_, retained := wa.state_store_get(store, .Outbound_Content, message_id)
		testing.expect(t, !pending && !retained)
	}
}

@(test)
private_send_reaches_every_device_of_the_person :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	context.user_ptr = peer
	id, error := wa.socket_send_private_text(&peer.socket, "222@s.whatsapp.net", "hello both")
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, !peer.failed && peer.durable)
	testing.expect_value(t, peer.private_devices, 2)
	// The first send to a contact issues this account's privacy token; a
	// resend in the same week does not.
	testing.expect_value(t, peer.privacy_issues, 1)
	text, decode_error := wa.text_message_decode(peer.last_plain[:peer.last_size])
	testing.expect_value(t, decode_error, wa.Message_Error.None)
	testing.expect_value(t, text.text, "hello both")
	testing.expect_value(t, len(peer.raw), 1)
	if len(peer.raw) != 1 {
		return
	}

	document, decoded := wa.binary_node_decode(peer.raw[0])
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decoded.kind, wa.Binary_Node_Error_Kind.None)
	to, _ := wa.node_attr(document.root, "to")
	testing.expect_value(t, to, "222@s.whatsapp.net")
	testing.expect(t, wa.node_child(document.root, "enc") == nil)

	// A device that lost its session cannot decrypt and asks again; only it
	// gets a resend, under the same ID.
	wa.signal_session_clear(&peer.pairwise[1])
	peer.pairwise[1] = {}
	retry_attrs := []wa.Binary_Node_Attribute{{"id", id}, {"from", "222:2@s.whatsapp.net"}, {"type", "retry"}}

	retry_error := wa.socket_retry_outgoing(&peer.socket, {tag = "receipt", attrs = retry_attrs})
	testing.expect_value(t, retry_error.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, !peer.failed && peer.durable)
	testing.expect_value(t, len(peer.raw), 2)
	testing.expect_value(t, peer.private_devices, 1)
	again, _ := wa.text_message_decode(peer.last_plain[:peer.last_size])
	testing.expect_value(t, again.text, "hello both")
	if len(peer.raw) != 2 {
		return
	}

	resend, resend_decoded := wa.binary_node_decode(peer.raw[1])
	defer wa.binary_document_destroy(&resend)

	testing.expect_value(t, resend_decoded.kind, wa.Binary_Node_Error_Kind.None)
	resend_to, _ := wa.node_attr(resend.root, "to")
	resend_id, _ := wa.node_attr(resend.root, "id")
	testing.expect_value(t, resend_to, "222:2@s.whatsapp.net")
	testing.expect_value(t, resend_id, id)
	// Like whatsmeow and Baileys, the resend names its attempt and stays on
	// the requesting device.
	fanout, _ := wa.node_attr(resend.root, "device_fanout")
	testing.expect_value(t, fanout, "false")
	resend_enc := wa.node_child(resend.root, "enc")
	testing.expect(t, resend_enc != nil)
	if resend_enc != nil {
		attempt, _ := wa.node_attr(resend_enc^, "count")
		testing.expect_value(t, attempt, "1")
	}

	// Someone else cannot ask for it.
	stranger_attrs := []wa.Binary_Node_Attribute{{"id", id}, {"from", "333:1@s.whatsapp.net"}, {"type", "retry"}}

	stranger := wa.socket_retry_outgoing(&peer.socket, {tag = "receipt", attrs = stranger_attrs})
	testing.expect_value(t, stranger.kind, wa.Socket_Error_Kind.Protocol_Error)
	testing.expect_value(t, len(peer.raw), 2)
}

@(test)
private_reaction_reaches_every_device_with_the_hide_mark :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	context.user_ptr = peer
	received := wa.Socket_Message {
		participant = "222:1@s.whatsapp.net",
		id          = "3EB0QUESTION",
	}

	id, error := wa.socket_react(&peer.socket, &received, "👍")
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, !peer.failed && peer.durable)
	testing.expect_value(t, peer.private_devices, 2)
	reaction, decode_error := wa.reaction_message_decode(peer.last_plain[:peer.last_size])
	testing.expect_value(t, decode_error.kind, wa.Media_Error_Kind.None)
	testing.expect_value(t, reaction.text, "👍")
	testing.expect_value(t, reaction.key.remote_jid, "222@s.whatsapp.net")
	testing.expect_value(t, len(peer.raw), 1)
	if len(peer.raw) == 1 {
		reaction_stanza_expect(t, peer.raw[0])
	}
}

// Device 222:2 was pinned under a key it no longer has, as after a reinstall.
// By default the fetched key replaces the pin and both devices get the
// message. Under strict_identity only that device is skipped.
@(test)
private_send_to_a_device_with_a_new_key_trusts_it_or_skips_only_it :: proc(t: ^testing.T) {
	for strict in ([]bool{false, true}) {
		peer := send_peer_new()
		defer send_peer_destroy(peer)

		context.user_ptr = peer
		peer.socket.config.strict_identity = strict
		stale: [32]u8
		stale[0] = 9
		assert(wa.state_store_set(&peer.store, .Identity, "222:2@s.whatsapp.net", stale[:]).kind == .None)

		id, error := wa.socket_send_private_text(&peer.socket, "222@s.whatsapp.net", "hello again")
		defer delete(id)

		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
		testing.expect(t, !peer.failed && peer.durable)
		testing.expect_value(t, peer.private_devices, strict ? 1 : 2)

		current := send_peer_bundle(peer.local[1]).identity_public
		pin, _ := wa.state_store_get(&peer.store, .Identity, "222:2@s.whatsapp.net")
		expected := stale if strict else current
		testing.expect(t, bytes.equal(pin, expected[:]))

		event, read_error := wa.socket_read(&peer.socket)
		testing.expect_value(t, read_error.kind, wa.Socket_Error_Kind.None)
		testing.expect_value(t, event.kind, wa.Socket_Event_Kind.Identity_Change)
		testing.expect_value(t, wa.socket_identity_change_jid(&event.identity), "222:2@s.whatsapp.net")
		testing.expect(t, event.identity.previous == stale && event.identity.current == current)
		testing.expect_value(t, event.identity.trusted, !strict)
	}
}

group_retry_receipt :: proc(id, participant: string, attrs: ^[4]wa.Binary_Node_Attribute) -> wa.Binary_Node {
	attrs^ = {{"id", id}, {"from", "123@g.us"}, {"participant", participant}, {"type", "retry"}}

	return {tag = "receipt", attrs = attrs[:]}
}

// A member who joined after the send knows its ID from a later reply. Being in
// the group now does not entitle them to the message.
@(test)
group_retry_resends_only_to_people_the_message_was_first_sent_to :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	context.user_ptr = peer
	peer.late_member = true
	id, error := wa.socket_send_text(&peer.socket, "123@g.us", "before 333 joined")
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(peer.raw), 1)

	attrs: [4]wa.Binary_Node_Attribute
	revision, key_queries := peer.store.revision, peer.key_queries
	joined := wa.socket_retry_outgoing(&peer.socket, group_retry_receipt(id, "333:1@s.whatsapp.net", &attrs))
	testing.expect_value(t, joined.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(peer.raw), 1)
	testing.expect_value(t, peer.store.revision, revision)
	testing.expect_value(t, peer.key_queries, key_queries)

	// A first recipient is served twice: a resend must keep the saved list.
	for attempt in 1 ..= 2 {
		wa.signal_session_clear(&peer.pairwise[1])
		peer.pairwise[1] = {}
		peer.last_size = 0
		served := wa.socket_retry_outgoing(&peer.socket, group_retry_receipt(id, "222:2@s.whatsapp.net", &attrs))
		testing.expect_value(t, served.kind, wa.Socket_Error_Kind.None)
		testing.expect(t, !peer.failed && peer.durable)
		testing.expect_value(t, len(peer.raw), 1 + attempt)
		text, _ := wa.text_message_decode(peer.last_plain[:peer.last_size])
		testing.expect_value(t, text.text, "before 333 joined")
	}

	// The list is durable, and the resends did not add the new member.
	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	testing.expect_value(t, wa.state_store_load(&reopened, peer.path, peer.store.identity).kind, .None)
	recipients, found, stored_error := wa.group_recipients_stored(&reopened, id)
	defer delete(recipients)

	testing.expect(t, found && stored_error.kind == .None)
	testing.expect(t, wa.group_recipient_listed(&reopened, recipients, "222:9@s.whatsapp.net"))
	testing.expect(t, !wa.group_recipient_listed(&reopened, recipients, "333:1@s.whatsapp.net"))
	again := wa.socket_retry_outgoing(&peer.socket, group_retry_receipt(id, "333:1@s.whatsapp.net", &attrs))
	testing.expect_value(t, again.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(peer.raw), 3)
}

// Messages saved by an earlier version do not name their recipients.
@(test)
group_retry_of_a_message_saved_without_recipients_sends_nothing :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	context.user_ptr = peer
	id, error := wa.socket_send_text(&peer.socket, "123@g.us", "saved long ago")
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	body := make([]u8, peer.last_size)
	defer delete(body)

	copy(body, peer.last_plain[:peer.last_size])
	assert(wa.socket_group_content_stage(&peer.socket, "123@g.us", "", id, body).kind == .None)

	attrs: [4]wa.Binary_Node_Attribute
	refused := wa.socket_retry_outgoing(&peer.socket, group_retry_receipt(id, "222:2@s.whatsapp.net", &attrs))
	testing.expect_value(t, refused.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(peer.raw), 1)
}

@(test)
group_send_leaves_a_refused_device_out_of_the_sender_key_membership :: proc(t: ^testing.T) {
	for strict in ([]bool{false, true}) {
		peer := send_peer_new()
		defer send_peer_destroy(peer)

		context.user_ptr = peer
		peer.socket.config.strict_identity = strict
		key_name :: "123@g.us|111:1@s.whatsapp.net"

		first, first_error := wa.socket_send_text(&peer.socket, "123@g.us", "hello both")
		defer delete(first)

		testing.expect_value(t, first_error.kind, wa.Socket_Error_Kind.None)
		before := group_sender_signing_key(&peer.store, key_name)

		// 222:2 registered again: both ends lost the session and our pin is old.
		stale: [32]u8
		stale[0] = 9
		assert(wa.state_store_set(&peer.store, .Identity, "222:2@s.whatsapp.net", stale[:]).kind == .None)
		assert(wa.state_store_delete(&peer.store, .Session, "222:2@s.whatsapp.net").kind == .None)
		wa.signal_session_clear(&peer.pairwise[1])
		wa.signal_group_record_clear(&peer.groups[1])

		id, error := wa.socket_send_text(&peer.socket, "123@g.us", "hello group")
		defer delete(id)

		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
		testing.expect(t, !peer.failed && peer.durable)
		members, found := wa.state_store_get(&peer.store, .Sender_Key_Membership, key_name)
		testing.expect(t, found)
		testing.expect(t, strings.contains(string(members), "222:1@s.whatsapp.net"))
		testing.expect_value(t, strings.contains(string(members), "222:2@s.whatsapp.net"), !strict)

		// Refused or accepted under its new key, 222:2 rotates the sender key, so
		// the chain of its old installation cannot read this message.
		testing.expect(t, group_sender_signing_key(&peer.store, key_name) != before)

		// Only the change rotates it, not every later send.
		rotated := group_sender_signing_key(&peer.store, key_name)
		if !strict {
			later, later_error := wa.socket_send_text(&peer.socket, "123@g.us", "hello again")
			defer delete(later)

			testing.expect_value(t, later_error.kind, wa.Socket_Error_Kind.None)
			testing.expect(t, group_sender_signing_key(&peer.store, key_name) == rotated)
		}

		testing.expect_value(t, len(peer.socket.identity_changes), 1)
	}
}

// The current sender key's public signing key. Its chain advances on every
// send, but this changes only when the key rotates.
group_sender_signing_key :: proc(store: ^wa.State_Store, key_name: string) -> [32]u8 {
	data, found := wa.state_store_get(store, .Sender_Key, key_name)
	assert(found)
	record := new(wa.Signal_Group_Record)
	defer {
		wa.signal_group_record_clear(record)
		free(record)
	}

	assert(wa.signal_group_record_decode(record, data) == .None)
	assert(record.count > 0)

	return record.states[record.count - 1].signing_public
}

// A notice that arrives while a send waits for keys commits on its own. The
// send copies the store only after the keys arrive, so it cannot undo it.
@(test)
a_save_made_while_a_send_waits_for_keys_survives_the_send :: proc(t: ^testing.T) {
	for chat in ([]string{"123@g.us", "222@s.whatsapp.net"}) {
		peer := send_peer_new()
		defer send_peer_destroy(peer)

		context.user_ptr = peer
		other_pin: [32]u8
		other_pin[0] = 7
		assert(wa.state_store_set(&peer.store, .Identity, "333:1@s.whatsapp.net", other_pin[:]).kind == .None)

		// 222:2 has no session, so the send asks for its keys.
		assert(wa.state_store_delete(&peer.store, .Session, "222:2@s.whatsapp.net").kind == .None)
		wa.signal_session_clear(&peer.pairwise[1])
		wa.signal_group_record_clear(&peer.groups[1])
		peer.before_keys = proc(peer: ^Send_Peer) {
			attrs := []wa.Binary_Node_Attribute {
				{"from", "333@s.whatsapp.net"},
				{"type", "encrypt"},
				{"id", "identity-notice"},
			}
			send_peer_enqueue(peer, {tag = "notification", attrs = attrs, content = []wa.Binary_Node{{tag = "identity"}}})
		}

		id: string
		error: wa.Socket_Error
		if chat == "123@g.us" {
			id, error = wa.socket_send_text(&peer.socket, chat, "hello")
		} else {
			id, error = wa.socket_send_private_text(&peer.socket, chat, "hello")
		}

		defer delete(id)

		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
		testing.expect(t, !peer.failed && peer.durable)
		testing.expect(t, peer.key_queries > 0)
		_, still_pinned := wa.state_store_get(&peer.store, .Identity, "333:1@s.whatsapp.net")
		testing.expectf(t, !still_pinned, "%s send restored a pin the notice cleared", chat)
		_, session := wa.state_store_get(&peer.store, .Session, "222:2@s.whatsapp.net")
		testing.expect(t, session)
	}
}
