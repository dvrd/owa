package whatsapp_test

import "core:bytes"
import "core:fmt"
import "core:testing"
import "core:time"
import test_fixtures "../fixtures/client"
import wa "shared:whatsapp"

IDENTITY_SENDER :: "111:1@s.whatsapp.net"
IDENTITY_DEVICE :: "555:1@s.whatsapp.net"
IDENTITY_PRIOR :: IDENTITY_DEVICE + "#prior-base"

identity_changed_prekey :: proc() -> (
	f: ^test_fixtures.Negative_Ack_Fixture,
	encrypted: []u8,
	sender_public, old: [32]u8,
) {
	f, encrypted, sender_public = inbound_unpinned_prekey()
	old = identity_api_pin(7)
	assert(wa.state_store_set(&f.store, .Identity, IDENTITY_SENDER, old[:]).kind == .None)
	assert(wa.state_store_set(&f.store, .Session, IDENTITY_SENDER + "#old-base", []u8{1}).kind == .None)
	assert(wa.state_store_set(&f.store, .Sender_Key, "123@g.us|" + IDENTITY_SENDER, []u8{1}).kind == .None)
	assert(wa.state_store_set(&f.store, .Session, "222:1@s.whatsapp.net", []u8{1}).kind == .None)

	return
}

identity_changed_prekey_destroy :: proc(f: ^test_fixtures.Negative_Ack_Fixture, encrypted: []u8) {
	delete(f.socket.config.prekey_path)
	delete(f.socket.identity_changes)
	delete(f.socket.identity_pending)
	delete(encrypted)
	test_fixtures.negative_ack_destroy(f)
}

@(test)
identity_change_is_accepted_by_default_and_the_message_decrypts :: proc(t: ^testing.T) {
	f, encrypted, sender_public, old := identity_changed_prekey()
	defer identity_changed_prekey_destroy(f, encrypted)

	node := inbound_alias_node(encrypted, false, false)
	defer inbound_alias_node_destroy(node)

	node.content.([]wa.Binary_Node)[0].attrs[0].value = "pkmsg"
	event, error := inbound_alias_process(f, node)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, event.kind, wa.Socket_Event_Kind.Message)

	if event.message != nil {
		wa.socket_message_destroy(event.message)
	}

	pin, pinned := wa.state_store_get(&f.store, .Identity, IDENTITY_SENDER)
	testing.expect(t, pinned && bytes.equal(pin, sender_public[:]))
	testing.expect(t, identity_api_has(&f.store, .Session, IDENTITY_SENDER))
	testing.expect(t, !identity_api_has(&f.store, .Session, IDENTITY_SENDER + "#old-base"))
	testing.expect(t, !identity_api_has(&f.store, .Sender_Key, "123@g.us|" + IDENTITY_SENDER))
	testing.expect(t, identity_api_has(&f.store, .Session, "222:1@s.whatsapp.net"))
	testing.expect_value(t, f.store.revision, f.store.durable_revision)

	// The change is the next event; the message was already handed out.
	read, read_error := wa.socket_read(&f.socket)
	testing.expect_value(t, read_error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, read.kind, wa.Socket_Event_Kind.Identity_Change)
	testing.expect_value(t, wa.socket_identity_change_jid(&read.identity), IDENTITY_SENDER)
	testing.expect(t, read.identity.previous == old && read.identity.current == sender_public)
	testing.expect(t, read.identity.trusted && !read.identity.announced)
	testing.expect_value(t, len(f.socket.identity_changes), 0)
}

@(test)
strict_identity_refuses_only_that_message_and_keeps_the_pin :: proc(t: ^testing.T) {
	for require_pin in ([]bool{false, true}) {
		f, encrypted, sender_public, old := identity_changed_prekey()
		defer identity_changed_prekey_destroy(f, encrypted)

		f.socket.config.strict_identity = !require_pin
		f.socket.config.require_pinned_identity = require_pin
		node := inbound_alias_node(encrypted, false, false)
		defer inbound_alias_node_destroy(node)

		node.content.([]wa.Binary_Node)[0].attrs[0].value = "pkmsg"
		revision := f.store.revision
		event, error := inbound_alias_process(f, node)
		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.Identity_Changed)
		testing.expect_value(t, event.kind, wa.Socket_Event_Kind.None)
		testing.expect_value(t, f.store.revision, revision)
		pin, _ := wa.state_store_get(&f.store, .Identity, IDENTITY_SENDER)
		testing.expect(t, bytes.equal(pin, old[:]))
		testing.expect(t, identity_api_has(&f.store, .Session, IDENTITY_SENDER + "#old-base"))

		testing.expect_value(t, len(f.socket.identity_changes), 1)
		if len(f.socket.identity_changes) == 1 {
			change := f.socket.identity_changes[0]
			testing.expect(t, change.previous == old && change.current == sender_public)
			testing.expect(t, !change.trusted && !change.announced)
		}

		// The application accepts the key; the sender's resend then decrypts.
		testing.expect_value(t, wa.socket_trust_identity(&f.socket, IDENTITY_SENDER, sender_public).kind, wa.Socket_Error_Kind.None)
		f.socket.config.require_pinned_identity = false
		resent, resent_error := inbound_alias_process(f, node)
		testing.expect_value(t, resent_error.kind, wa.Socket_Error_Kind.None)
		testing.expect_value(t, resent.kind, wa.Socket_Event_Kind.Message)

		if resent.message != nil {
			wa.socket_message_destroy(resent.message)
		}
	}
}

@(test)
strict_identity_message_is_acknowledged_with_a_retry_receipt :: proc(t: ^testing.T) {
	f, encrypted, _, _ := identity_changed_prekey()
	defer identity_changed_prekey_destroy(f, encrypted)

	f.socket.config.strict_identity = true
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.frame_transport_clear(&f.socket.client.frames)

	node := inbound_alias_node(encrypted, false, false)
	defer inbound_alias_node_destroy(node)

	node.content.([]wa.Binary_Node)[0].attrs[0].value = "pkmsg"
	event, error := wa.socket_process_node(&f.socket, node)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, event.kind, wa.Socket_Event_Kind.None)
	testing.expect_value(t, f.socket.phase, wa.Socket_Phase.Online)
	// A retry receipt, then the transport ACK.
	testing.expect_value(t, f.socket.client.noise.write_counter, u64(2))
	testing.expect_value(t, len(f.socket.identity_changes), 1)
}

identity_notice :: proc(from: string) -> (wa.Binary_Node, [4]wa.Binary_Node_Attribute, [1]wa.Binary_Node) {
	attrs := [4]wa.Binary_Node_Attribute{{"from", from}, {"type", "encrypt"}, {"id", "notice-1"}, {"t", "1700000000"}}
	children := [1]wa.Binary_Node{{tag = "identity"}}

	return {tag = "notification"}, attrs, children
}

@(test)
identity_notice_clears_the_numbers_pins_and_sessions_unless_strict :: proc(t: ^testing.T) {
	for strict in ([]bool{false, true}) {
		fixture := identity_api_fixture()
		defer identity_api_fixture_destroy(fixture)

		defer delete(fixture.socket.identity_changes)

		fixture.socket.config.strict_identity = strict
		pin := identity_api_pin(1)
		Named :: struct {
			kind: wa.State_Record_Kind,
			name: string,
		}

		owned := [?]Named {
			{.Identity, "555@s.whatsapp.net"},
			{.Identity, "555:2@s.whatsapp.net"},
			{.Session, "555:2@s.whatsapp.net"},
			{.Session, "555:3@s.whatsapp.net#prior-base"},
			{.Sender_Key, "123@g.us|555:3@s.whatsapp.net"},
		}

		others := [?]Named {
			{.Identity, "5551:2@s.whatsapp.net"},
			{.Session, "55:2@s.whatsapp.net"},
			{.Sender_Key, "123@g.us|999:1@s.whatsapp.net"},
		}

		for record in owned {
			assert(wa.state_store_set(&fixture.store, record.kind, record.name, pin[:]).kind == .None)
		}

		for record in others {
			assert(wa.state_store_set(&fixture.store, record.kind, record.name, pin[:]).kind == .None)
		}

		node, attrs, children := identity_notice("555@s.whatsapp.net")
		node.attrs = attrs[:]
		node.content = children[:]
		testing.expect_value(t, wa.socket_identity_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)

		for record in owned {
			testing.expectf(t, identity_api_has(&fixture.store, record.kind, record.name) == strict, "%v %s strict %v", record.kind, record.name, strict)
		}

		for record in others {
			testing.expectf(t, identity_api_has(&fixture.store, record.kind, record.name), "%v %s lost", record.kind, record.name)
		}

		// Strict mode writes nothing; otherwise the deletions are durable.
		testing.expect_value(t, fixture.store.revision == fixture.store.durable_revision, !strict)
		testing.expect_value(t, len(fixture.socket.identity_changes), 1)
		if len(fixture.socket.identity_changes) == 1 {
			change := &fixture.socket.identity_changes[0]
			testing.expect_value(t, wa.socket_identity_change_jid(change), "555@s.whatsapp.net")
			testing.expect(t, change.announced && change.trusted == !strict)
		}

		// Other encrypt notices and malformed senders are not identity changes.
		count := fixture.socket.identity_change_count
		children[0].tag = "count"
		testing.expect_value(t, wa.socket_identity_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
		children[0].tag = "identity"
		attrs[0].value = "123@g.us"
		testing.expect_value(t, wa.socket_identity_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
		testing.expect_value(t, fixture.socket.identity_change_count, count)
	}
}

@(test)
identity_notice_reissues_a_current_privacy_token :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	defer delete(fixture.socket.identity_changes)

	now := time.to_unix_seconds(time.now())
	issued := now - 3600
	storage: [64]u8
	encoded, _ := wa.privacy_token_encode(storage[:], {timestamp = now, token = []u8{8, 9}, sender_timestamp = issued})
	assert(wa.state_store_set(&fixture.store, .Privacy_Token, "222@s.whatsapp.net", encoded).kind == .None)
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&fixture.socket, &wire)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	node, attrs, children := identity_notice("222@s.whatsapp.net")
	node.attrs = attrs[:]
	node.content = children[:]
	testing.expect_value(t, wa.socket_identity_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
	plain: [512]u8
	document, decode := wa.binary_node_decode(transmute([]u8)test_fixtures.send_id_wire_plain(&wire, plain[:]))
	testing.expect_value(t, decode.kind, wa.Binary_Node_Error_Kind.None)
	defer wa.binary_document_destroy(&document)

	xmlns, _ := wa.node_attr(document.root, "xmlns")
	testing.expect(t, document.root.tag == "iq" && xmlns == "privacy")
	tokens := wa.node_child(document.root, "tokens")
	testing.expect(t, tokens != nil)
	if tokens != nil {
		token := wa.node_child(tokens^, "token")
		testing.expect(t, token != nil)
		if token != nil {
			jid, _ := wa.node_attr(token^, "jid")
			stamp, _ := wa.node_attr(token^, "t")
			testing.expect_value(t, jid, "222@s.whatsapp.net")
			testing.expect_value(t, stamp, fmt.tprintf("%d", issued))
		}
	}

	// A token issued before the cutoff is not sent again.
	stale := now - wa.PRIVACY_TOKEN_BUCKET * (wa.PRIVACY_TOKEN_BUCKETS + 1)
	encoded, _ = wa.privacy_token_encode(storage[:], {timestamp = now, token = []u8{8, 9}, sender_timestamp = stale})
	assert(wa.state_store_set(&fixture.store, .Privacy_Token, "222@s.whatsapp.net", encoded).kind == .None)
	counter := fixture.socket.client.noise.write_counter
	testing.expect_value(t, wa.socket_privacy_token_reissue(&fixture.socket, "222@s.whatsapp.net", now).kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, fixture.socket.client.noise.write_counter, counter)
}

@(test)
fetched_bundle_with_a_new_key_is_trusted_by_default_and_refused_when_strict :: proc(t: ^testing.T) {
	for strict in ([]bool{false, true}) {
		fixture := identity_api_fixture()
		defer identity_api_fixture_destroy(fixture)

		defer delete(fixture.socket.identity_changes)

		defer delete(fixture.socket.identity_pending)

		fixture.socket.config.strict_identity = strict
		device := IDENTITY_DEVICE
		old := identity_api_pin(1)
		bundle: wa.Signal_Prekey_Bundle
		bundle.identity_public = identity_api_pin(40)
		assert(wa.state_store_set(&fixture.store, .Identity, device, old[:]).kind == .None)
		assert(wa.state_store_set(&fixture.store, .Session, IDENTITY_PRIOR, []u8{1}).kind == .None)

		changed := wa.socket_outgoing_identity_validate(&fixture.store, device, &bundle, false)
		testing.expect_value(t, changed.kind, wa.Socket_Error_Kind.Identity_Changed)
		error := wa.socket_outgoing_identity_change(&fixture.socket, &fixture.store, device, device, &bundle)
		testing.expect_value(t, error.kind, strict ? wa.Socket_Error_Kind.Identity_Changed : wa.Socket_Error_Kind.None)
		pin, _ := wa.state_store_get(&fixture.store, .Identity, device)
		expected := old if strict else bundle.identity_public
		testing.expect(t, bytes.equal(pin, expected[:]))
		testing.expect_value(t, identity_api_has(&fixture.store, .Session, IDENTITY_PRIOR), strict)

		// An accepted key is an event only once the live store pins it.
		testing.expect_value(t, len(fixture.socket.identity_changes), strict ? 1 : 0)
		testing.expect_value(t, len(fixture.socket.identity_pending), strict ? 0 : 1)
		wa.socket_identity_changes_settle(&fixture.socket)
		testing.expect_value(t, len(fixture.socket.identity_pending), 0)
		testing.expect_value(t, len(fixture.socket.identity_changes), 1)
		if len(fixture.socket.identity_changes) == 1 {
			change := fixture.socket.identity_changes[0]
			testing.expect(t, change.previous == old && change.current == bundle.identity_public)
			testing.expect(t, change.trusted == !strict && !change.announced)
		}

		// Without a pin there is no previous key: a missing pin is not a change.
		count := fixture.socket.identity_change_count
		missing := wa.socket_outgoing_identity_change(&fixture.socket, &fixture.store, "777:1@s.whatsapp.net", "777:1@s.whatsapp.net", &bundle)
		testing.expect_value(t, missing.kind, wa.Socket_Error_Kind.Identity_Changed)
		testing.expect_value(t, fixture.socket.identity_change_count, count)
	}
}

@(test)
identity_address_of_user_matches_the_number_and_its_devices_only :: proc(t: ^testing.T) {
	base := "555@s.whatsapp.net"
	for address in ([]string{"555@s.whatsapp.net", "555:0@s.whatsapp.net", "555:12@s.whatsapp.net"}) {
		testing.expectf(t, wa.identity_address_of_user(address, base), "%s", address)
	}

	for address in ([]string{"5551@s.whatsapp.net", "55@s.whatsapp.net", "555:@s.whatsapp.net", "555:1a@s.whatsapp.net", "555:1@lid", "555@lid"}) {
		testing.expectf(t, !wa.identity_address_of_user(address, base), "%s", address)
	}

	members, error := wa.socket_group_members_without({"a", "b", "c"}, {"b"})
	defer delete(members)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, members, "a\nc")
}

@(test)
identity_change_events_are_bounded_for_an_application_that_never_reads :: proc(t: ^testing.T) {
	socket: wa.Socket
	defer delete(socket.identity_changes)

	for i in 0 ..< wa.MAX_IDENTITY_CHANGES + 3 {
		key: [32]u8
		key[0] = u8(i)
		wa.socket_identity_change_note(&socket, "555:1@s.whatsapp.net", {}, key, false, true)
	}

	testing.expect_value(t, len(socket.identity_changes), wa.MAX_IDENTITY_CHANGES)
	testing.expect_value(t, socket.identity_change_count, u64(wa.MAX_IDENTITY_CHANGES + 3))
	testing.expect_value(t, socket.identity_changes[0].current[0], u8(3))
}

@(test)
a_staged_change_waits_for_the_commit_that_pins_its_key :: proc(t: ^testing.T) {
	fixture := identity_api_fixture()
	defer identity_api_fixture_destroy(fixture)

	defer delete(fixture.socket.identity_changes)

	defer delete(fixture.socket.identity_pending)

	old, current := identity_api_pin(1), identity_api_pin(40)
	assert(wa.state_store_set(&fixture.store, .Identity, IDENTITY_DEVICE, old[:]).kind == .None)
	wa.socket_identity_change_stage(&fixture.socket, IDENTITY_DEVICE, IDENTITY_DEVICE, old, current)
	wa.socket_identity_change_stage(&fixture.socket, IDENTITY_DEVICE, IDENTITY_DEVICE, old, current)
	testing.expect_value(t, len(fixture.socket.identity_pending), 1)

	// A commit that does not pin the key, as when the transaction was dropped.
	unrelated: wa.State_Store
	defer wa.state_store_clear(&unrelated)

	assert(wa.socket_store_clone(&unrelated, &fixture.store).kind == .None)
	testing.expect_value(t, wa.socket_store_commit(&fixture.socket, &unrelated).kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(fixture.socket.identity_changes), 0)

	pinning: wa.State_Store
	defer wa.state_store_clear(&pinning)

	assert(wa.socket_store_clone(&pinning, &fixture.store).kind == .None)
	assert(wa.socket_identity_replace_stage(&pinning, IDENTITY_DEVICE, current).kind == .None)
	testing.expect_value(t, wa.socket_store_commit(&fixture.socket, &pinning).kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(fixture.socket.identity_pending), 0)
	testing.expect_value(t, len(fixture.socket.identity_changes), 1)
	if len(fixture.socket.identity_changes) == 1 {
		change := fixture.socket.identity_changes[0]
		testing.expect(t, change.trusted && change.previous == old && change.current == current)
	}

	// socket_poll reports a queued event without reading the network.
	ready, poll_error := wa.socket_poll(&fixture.socket, 0)
	testing.expect_value(t, poll_error.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, ready)
}

@(test)
an_unpinned_key_under_require_pinned_identity_is_reported_and_retried :: proc(t: ^testing.T) {
	f, encrypted, sender_public := inbound_unpinned_prekey()
	defer identity_changed_prekey_destroy(f, encrypted)

	f.socket.config.require_pinned_identity = true
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.frame_transport_clear(&f.socket.client.frames)

	node := inbound_alias_node(encrypted, false, false)
	defer inbound_alias_node_destroy(node)

	node.content.([]wa.Binary_Node)[0].attrs[0].value = "pkmsg"
	_, error := wa.socket_process_node(&f.socket, node)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	// A retry receipt, then the transport ACK.
	testing.expect_value(t, f.socket.client.noise.write_counter, u64(2))
	testing.expect_value(t, len(f.socket.identity_changes), 1)
	if len(f.socket.identity_changes) == 1 {
		change := f.socket.identity_changes[0]
		zero: [32]u8
		testing.expect(t, change.previous == zero && change.current == sender_public && !change.trusted)
	}
}

// This account's sender key of a group stays, but without its membership the
// next send to that group makes a new one.
@(test)
identity_change_forgets_the_membership_of_groups_the_person_receives :: proc(t: ^testing.T) {
	for notice in ([]bool{false, true}) {
		fixture := identity_api_fixture()
		defer identity_api_fixture_destroy(fixture)

		defer delete(fixture.socket.identity_changes)

		pin := identity_api_pin(1)
		me :: "|999:1@s.whatsapp.net"
		assert(wa.state_store_set(&fixture.store, .LID_Mapping, "pn:555@s.whatsapp.net", transmute([]u8)string("777@lid")).kind == .None)
		assert(wa.state_store_set(&fixture.store, .LID_Mapping, "lid:777@lid", transmute([]u8)string("555@s.whatsapp.net")).kind == .None)
		groups := [?]struct {
			name, members: string,
			forgotten:     bool,
		} {
			{"1@g.us" + me, "111:1@s.whatsapp.net\n555:1@s.whatsapp.net", true},
			{"2@g.us" + me, "111:1@lid\n777:1@lid", true},
			{"3@g.us" + me, "5551:1@s.whatsapp.net\n111:1@s.whatsapp.net", false},
			// Another device of the person changes only with a notice.
			{"4@g.us" + me, "555:2@s.whatsapp.net", notice},
		}

		for group in groups {
			assert(wa.state_store_set(&fixture.store, .Sender_Key, group.name, pin[:]).kind == .None)
			assert(wa.state_store_set(&fixture.store, .Sender_Key_Membership, group.name, transmute([]u8)group.members).kind == .None)
		}

		if notice {
			node, attrs, children := identity_notice("555@s.whatsapp.net")
			node.attrs = attrs[:]
			node.content = children[:]
			testing.expect_value(t, wa.socket_identity_notification(&fixture.socket, node).kind, wa.Socket_Error_Kind.None)
		} else {
			testing.expect_value(t, wa.socket_identity_replace_stage(&fixture.store, IDENTITY_DEVICE, pin).kind, wa.Socket_Error_Kind.None)
		}

		for group in groups {
			testing.expect(t, identity_api_has(&fixture.store, .Sender_Key, group.name))
			testing.expectf(t, identity_api_has(&fixture.store, .Sender_Key_Membership, group.name) != group.forgotten, "%s notice %v", group.name, notice)
		}
	}
}
