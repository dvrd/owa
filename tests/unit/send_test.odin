package whatsapp_test

import "core:bytes"
import "core:crypto"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../fixtures/message_transport"
import test_fixtures "../fixtures/client"
import "shared:surf"
import wa "shared:whatsapp"

@(test)
group_recipient_lists_preserve_normalized_members_and_exclude_only_the_sending_device :: proc(t: ^testing.T) {
	participants := []wa.Group_Participant{
		{jid = "111:2@s.whatsapp.net", lid = "777@lid"},
		{jid = "777@lid", phone_number = "111@c.us"},
		{jid = "888@lid", phone_number = "222@s.whatsapp.net"},
	}

	for mode in ([]string{"pn", "lid"}) {
		users: [dynamic]string
		defer {
			for user in users {
				delete(user)
			}

			delete(users)
		}

		err := wa.socket_group_users_collect({addressing_mode = mode, participants = participants}, &users)
		testing.expect_value(t, err.kind, .None)
		if testing.expect_value(t, len(users), 2) {
			testing.expect_value(t, users[0], "111@s.whatsapp.net" if mode == "pn" else "777@lid")
			testing.expect_value(t, users[1], "222@s.whatsapp.net" if mode == "pn" else "888@lid")
		}
	}

	devices: [dynamic]string
	defer {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	batch := []wa.Remote_Device{
		{user_jid = "111@s.whatsapp.net", id = 2}, {user_jid = "777@lid", id = 2},
		{user_jid = "111@s.whatsapp.net", id = 3}, {user_jid = "222@s.whatsapp.net", id = 0},
	}

	for _ in 0 ..< 2 {
		err := wa.socket_group_devices_append(batch, &devices, "111:2@s.whatsapp.net", "777:2@lid", true)
		testing.expect_value(t, err.kind, .None)
	}

	if testing.expect_value(t, len(devices), 2) {
		testing.expect_value(t, devices[0], "111:3@s.whatsapp.net")
		testing.expect_value(t, devices[1], "222@s.whatsapp.net")
	}
}

Group_Allocation_Fault :: struct {
	backing: mem.Allocator,
	reject, calls: int,
}

group_allocate :: proc(
	data: rawptr, mode: mem.Allocator_Mode, size, alignment: int,
	old: rawptr, old_size: int, loc := #caller_location,
) -> ([]u8, mem.Allocator_Error) {
	fault := cast(^Group_Allocation_Fault)data
	growing :: bit_set[mem.Allocator_Mode]{.Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed}

	if size > 0 && mode in growing {
		fault.calls += 1
		if fault.calls == fault.reject {
			return nil, .Out_Of_Memory
		}
	}

	return fault.backing.procedure(fault.backing.data, mode, size, alignment, old, old_size, loc)
}

@(test)
group_summaries_release_the_owned_prefix_on_each_allocation_failure :: proc(t: ^testing.T) {
	nodes := []wa.Binary_Node{
		{tag = "group", attrs = {{"id", "123"}, {"subject", "first"}}},
		{tag = "group", attrs = {{"id", "456@g.us"}, {"subject", "second"}}},
	}

	iq := wa.Binary_Node{
		tag = "iq", attrs = {{"type", "result"}, {"id", "r"}},
		content = []wa.Binary_Node{{tag = "groups", content = nodes}},
	}

	allocations := 0
	for reject := 0; reject <= allocations; reject += 1 {
		fault := Group_Allocation_Fault{backing = context.allocator, reject = reject}

		context.allocator = {procedure = group_allocate, data = &fault}

		groups, err := wa.socket_groups_decode(iq, "r")
		context.allocator = fault.backing
		defer wa.socket_group_summaries_destroy(&groups)

		if reject == 0 {
			allocations = fault.calls
			testing.expect(t, allocations > 0)
			testing.expect_value(t, err.kind, .None)
			if testing.expect_value(t, len(groups), 2) {
				testing.expect_value(t, groups[0].jid, "123@g.us")
				testing.expect_value(t, groups[1].subject, "second")
			}
		} else {
			testing.expect_value(t, err.kind, .Allocation_Failed)
			testing.expect_value(t, err.allocation, .Out_Of_Memory)
			testing.expect_value(t, len(groups), 0)
		}
	}
}

@(test)
group_device_selection_keeps_the_last_alias_and_propagates_allocation_failures :: proc(t: ^testing.T) {
	store: wa.State_Store
	assert(wa.state_store_init(&store, {0 = 1}).kind == .None)
	defer wa.state_store_clear(&store)

	assert(wa.state_store_set(&store, .LID_Mapping, "pn:111@s.whatsapp.net", transmute([]u8)string("777@lid")).kind == .None)
	assert(wa.state_store_set(&store, .LID_Mapping, "lid:777@lid", transmute([]u8)string("111@s.whatsapp.net")).kind == .None)
	socket := wa.Socket{store = &store}

	allocations := 0
	for reject := 0; reject <= allocations; reject += 1 {
		devices := make([]string, 2)
		devices[0] = strings.clone("111:2@s.whatsapp.net")
		devices[1] = strings.clone("777:2@lid")
		fault := Group_Allocation_Fault{backing = context.allocator, reject = reject}

		context.allocator = {procedure = group_allocate, data = &fault}

		selected, err := wa.socket_group_device_select(&socket, devices, "111:2@s.whatsapp.net")
		context.allocator = fault.backing
		defer {
			for jid in selected {
				delete(jid)
			}

			delete(selected)
		}

		if reject == 0 {
			allocations = fault.calls
			testing.expect(t, allocations > 0)
			testing.expect_value(t, err.kind, .None)
			if testing.expect_value(t, len(selected), 1) {
				testing.expect_value(t, selected[0], "777:2@lid")
			}
		} else {
			testing.expect_value(t, err.kind, .Allocation_Failed)
			testing.expect_value(t, err.allocation, .Out_Of_Memory)
			testing.expect_value(t, len(selected), 0)
		}
	}
}

@(test)
send_id_conflicting_commit_preserves_pending_wire_and_durable_state :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	revision := fixture.store.revision
	error := wa.socket_group_outbound_commit(
		&fixture.socket,
		"456@g.us",
		"",
		"stable-id",
		"",
		"",
		transmute([]u8)string("replacement content"),
		transmute([]u8)string("replacement wire"),
	)
	testing.expect_value(t, error.kind, .Invalid_Config)
	wire, present := wa.state_store_get(&fixture.store, .Outbound_Message, "stable-id")
	testing.expect(t, present && bytes.equal(wire, transmute([]u8)string("original wire")))
	testing.expect_value(t, fixture.store.revision, revision)
	restored: wa.State_Store
	defer wa.state_store_clear(&restored)

	loaded := wa.state_store_load(&restored, fixture.path, fixture.store.identity)
	testing.expect_value(t, loaded.kind, .None)
	durable, found := wa.state_store_get(&restored, .Outbound_Message, "stable-id")
	testing.expect(t, found && bytes.equal(durable, transmute([]u8)string("original wire")))
}

@(test)
send_id_conflict_is_rejected_before_metadata_or_cryptographic_work :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	revision := fixture.store.revision
	id, error := wa.socket_send_group(
		&fixture.socket,
		"456@g.us",
		transmute([]u8)string("replacement content"),
		message_id = "stable-id",
	)
	defer delete(id)

	testing.expect_value(t, error.kind, .Invalid_Config)
	testing.expect_value(t, id, "")
	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, fixture.socket.sequence, u64(0))
	testing.expect_value(t, fixture.socket.phase, .Online)
}

@(test)
send_id_pending_same_intent_reuses_id_without_queries_or_new_state :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	revision := fixture.store.revision
	id, error := wa.socket_send_group(
		&fixture.socket,
		"123@g.us",
		transmute([]u8)string("original content"),
		message_id = "stable-id",
	)
	defer delete(id)

	// No initialized wire client: replay fails closed, retaining the original ID and packet.
	testing.expect_value(t, error.kind, .Session_Failed)
	testing.expect_value(t, id, "stable-id")
	testing.expect_value(t, fixture.socket.sequence, u64(0))
	testing.expect_value(t, fixture.store.revision, revision)
	wire, present := wa.state_store_get(&fixture.store, .Outbound_Message, "stable-id")
	testing.expect(t, present && bytes.equal(wire, transmute([]u8)string("original wire")))
}

@(test)
send_id_retained_content_does_not_fabricate_acknowledgment :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	assert(wa.state_store_delete(&fixture.store, .Outbound_Message, "stable-id").kind == .None)
	id, handled, error := wa.socket_group_existing_send(
		&fixture.socket,
		"123@g.us",
		"",
		"stable-id",
		"",
		transmute([]u8)string("original content"),
	)
	defer delete(id)

	testing.expect(t, !handled)
	testing.expect_value(t, error.kind, .None)
}

send_id_media_fixture :: proc(fixture: ^test_fixtures.Send_Id_Fixture) {
	assert(wa.state_store_delete(&fixture.store, .Outbound_Content, "stable-id").kind == .None)
	assert(wa.state_store_delete(&fixture.store, .Outbound_Message, "stable-id").kind == .None)
	hash := wa.sha256(transmute([]u8)string("%PDF-original"))
	key: [32]u8
	key[0] = 1
	message := wa.Media_Message {
		kind            = .Document,
		url             = "https://mmg.whatsapp.net/a.enc",
		direct_path     = "/a.enc",
		mime_type       = "application/pdf",
		caption         = "caption",
		file_name       = "a.pdf",
		media_key       = key[:],
		file_sha256     = hash[:],
		file_enc_sha256 = hash[:],
		file_length     = 13,
		has_file_length = true,
	}

	buffer: [1024]u8
	count, error := wa.media_message_encode(buffer[:], message)
	assert(error.kind == .None)
	assert(
		wa.socket_group_outbound_commit(&fixture.socket, "123@g.us", "document", "stable-id", "", "", buffer[:count], transmute([]u8)string("original media wire")).kind ==
		.None,
	)
}

@(test)
send_id_high_level_document_replay_does_not_upload_again :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	send_id_media_fixture(fixture)
	wire_capture: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&fixture.socket, &wire_capture)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	revision := fixture.store.revision
	id, error := wa.socket_send_document(
		&fixture.socket,
		"123@g.us",
		transmute([]u8)string("%PDF-original"),
		"a.pdf",
		"caption",
		"application/pdf",
		"stable-id",
	)
	defer delete(id)

	testing.expect_value(t, id, "stable-id")
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, test_fixtures.send_id_http_calls, 0)
	testing.expect(t, wire_capture.used > 0)
	plain: [1024]u8
	testing.expect_value(t, test_fixtures.send_id_wire_plain(&wire_capture, plain[:]), "original media wire")
	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, fixture.socket.sequence, u64(0))
	wire, found := wa.state_store_get(&fixture.store, .Outbound_Message, "stable-id")
	testing.expect(t, found && string(wire) == "original media wire")
}

@(test)
send_id_high_level_document_conflicts_fail_before_upload :: proc(t: ^testing.T) {
	fixture := test_fixtures.send_id_fixture()
	defer test_fixtures.send_id_fixture_destroy(fixture)

	send_id_media_fixture(fixture)
	fixture.socket.config.http_execute = test_fixtures.send_id_http
	test_fixtures.send_id_http_calls = 0

	for row in ([]struct {
			group, content, name, caption: string,
		} {
			{"456@g.us", "%PDF-original", "a.pdf", "caption"},
			{"123@g.us", "%PDF-changed!", "a.pdf", "caption"},
			{"123@g.us", "%PDF-original", "b.pdf", "caption"},
			{"123@g.us", "%PDF-original", "a.pdf", "changed"},
		}) {
		id, error := wa.socket_send_document(
			&fixture.socket,
			row.group,
			transmute([]u8)row.content,
			row.name,
			row.caption,
			"application/pdf",
			"stable-id",
		)
		delete(id)
		testing.expect_value(t, error.kind, .Invalid_Config)
		testing.expect_value(t, fixture.socket.sequence, u64(0))
		testing.expect_value(t, test_fixtures.send_id_http_calls, 0)
		fixture.socket.phase = .Online
	}
}

group_partial_session_install :: proc(store: ^wa.State_Store, address: string) {
	local := inbound_alias_local(0, 100)
	remote := inbound_alias_local(96, 200)
	remote_public := wa.signal_curve_public(remote.identity_private)
	bundle := wa.Signal_Prekey_Bundle {
		registration_id      = remote.registration_id,
		identity_public      = remote_public,
		signed_prekey_id     = remote.signed_prekey_id,
		signed_prekey_public = wa.signal_curve_public(remote.signed_prekey_private),
		has_prekey           = true,
		prekey_id            = remote.prekey_id,
		prekey_public        = wa.signal_curve_public(remote.prekey_private),
	}

	signed: [33]u8
	signed[0] = 5
	copy(signed[1:], bundle.signed_prekey_public[:])
	signature, sign_error := wa.signal_curve_sign(remote.identity_private, signed[:])
	assert(sign_error == .None)
	bundle.signed_prekey_signature = signature

	session: wa.Signal_Session
	defer wa.signal_session_clear(&session)

	assert(
		wa.signal_session_init_initiator(
			&session,
			local.identity_private,
			local.registration_id,
			bundle,
			remote_public,
		).kind ==
		.None,
	)

	count, encoded := wa.signal_session_encode(nil, &session)
	assert(encoded.kind == .Destination_Undersized)
	data := make([]u8, count)
	defer {
		crypto.zero_explicit(raw_data(data), len(data))
		delete(data)
	}

	_, encoded = wa.signal_session_encode(data, &session)
	assert(encoded.kind == .None)
	assert(wa.state_store_set(store, .Session, address, data).kind == .None)
	assert(wa.state_store_set(store, .Identity, address, remote_public[:]).kind == .None)
}

@(test)
group_send_device_two_failure_does_not_commit_device_one :: proc(t: ^testing.T) {
	directory, directory_error := os.make_directory_temp("", "whatsapp-group-partial-*", context.allocator)
	assert(directory_error == nil)
	defer {
		assert(os.remove_all(directory) == nil)
		delete(directory)
	}

	path := fmt.aprintf("%s/state", directory)
	defer delete(path)

	store: wa.State_Store
	identity: [32]u8
	identity[0] = 1
	assert(wa.state_store_init(&store, identity).kind == .None)
	defer wa.state_store_clear(&store)

	device_one := "111:1@s.whatsapp.net"
	device_two := "222:1@s.whatsapp.net"
	group_partial_session_install(&store, device_one)
	group_partial_session_install(&store, device_two)
	assert(wa.state_store_delete(&store, .Identity, device_two).kind == .None)
	assert(wa.state_store_set(&store, .Contact_Sync_State, "ready", []u8{1}).kind == .None)
	session_before, session_present := wa.state_store_get(&store, .Session, device_one)
	identity_before, identity_present := wa.state_store_get(&store, .Identity, device_one)
	foreign_before, foreign_present := wa.state_store_get(&store, .Session, device_two)
	assert(session_present && identity_present && foreign_present)
	session_copy := bytes.clone(session_before)
	defer delete(session_copy)

	identity_copy := bytes.clone(identity_before)
	defer delete(identity_copy)

	foreign_copy := bytes.clone(foreign_before)
	defer delete(foreign_copy)

	revision := store.revision
	records := len(store.records)
	socket := wa.Socket {
		phase = .Online,
		store = &store,
		config = {state_path = path, peer_record_retention = 24 * time.Hour},
	}

	devices := []string{device_one, device_two}
	id, error := wa.socket_group_send_prepared(
		&socket,
		"123@g.us",
		"pn",
		"",
		"partial-group-1",
		"",
		"100@s.whatsapp.net",
		[]u8{1},
		devices,
	)
	defer delete(id)

	testing.expect_value(t, error.kind, .Identity_Changed)
	testing.expect(t, error.kind != .None)
	testing.expect_value(t, id, "")
	testing.expect_value(t, store.revision, revision)
	testing.expect_value(t, len(store.records), records)
	session_after, session_found := wa.state_store_get(&store, .Session, device_one)
	testing.expect(t, session_found && bytes.equal(session_after, session_copy))
	identity_after, identity_found := wa.state_store_get(&store, .Identity, device_one)
	testing.expect(t, identity_found && bytes.equal(identity_after, identity_copy))
	foreign_after, foreign_found := wa.state_store_get(&store, .Session, device_two)
	_, foreign_identity := wa.state_store_get(&store, .Identity, device_two)
	_, pending := wa.state_store_get(&store, .Outbound_Message, "partial-group-1")
	testing.expect(t, foreign_found && bytes.equal(foreign_after, foreign_copy))
	testing.expect(t, !foreign_identity && !pending)
	ready, ready_found := wa.state_store_get(&store, .Contact_Sync_State, "ready")
	testing.expect(t, ready_found && len(ready) == 1 && ready[0] == 1)
}

@(test)
outgoing_identity_validate_gates_a_missing_pin_on_the_socket_setting :: proc(t: ^testing.T) {
	store: wa.State_Store
	identity: [32]u8
	identity[0] = 1
	assert(wa.state_store_init(&store, identity).kind == .None)
	defer wa.state_store_clear(&store)

	address := "111:1@s.whatsapp.net"
	bundle: wa.Signal_Prekey_Bundle
	bundle.identity_public[0] = 9
	open := wa.socket_outgoing_identity_validate(
		&store,
		address,
		&bundle,
		require_pinned_identity = false,
	)
	testing.expect_value(t, open.kind, .None)
	_, stored := wa.state_store_get(&store, .Identity, address)
	testing.expect(t, !stored)

	closed := wa.socket_outgoing_identity_validate(
		&store,
		address,
		&bundle,
		require_pinned_identity = true,
	)
	testing.expect_value(t, closed.kind, .Identity_Changed)
	_, stored = wa.state_store_get(&store, .Identity, address)
	testing.expect(t, !stored)

	other: [32]u8
	other[0] = 3
	assert(wa.state_store_set(&store, .Identity, address, other[:]).kind == .None)

	for require_pin in ([]bool{false, true}) {
		changed := wa.socket_outgoing_identity_validate(
			&store,
			address,
			&bundle,
			require_pinned_identity = require_pin,
		)
		testing.expect_value(t, changed.kind, .Identity_Changed)
		kept, found := wa.state_store_get(&store, .Identity, address)
		testing.expect(t, found && bytes.equal(kept, other[:]))
	}
}

Private_Text_Fixture :: struct {
	directory, path: string,
	store:           wa.State_Store,
	auth:            wa.Auth_State,
	prekeys:         wa.Prekey_Store,
	socket:          wa.Socket,
}

private_text_fixture :: proc() -> ^Private_Text_Fixture {
	fixture := new(Private_Text_Fixture)
	directory, error := os.make_directory_temp("", "whatsapp-private-text-*", context.allocator)
	assert(error == nil)
	fixture.directory = directory
	fixture.path = fmt.aprintf("%s/state", directory)
	identity: [32]u8
	identity[0] = 1
	assert(wa.state_store_init(&fixture.store, identity).kind == .None)
	fixture.socket = {
		phase = .Online,
		auth = &fixture.auth,
		store = &fixture.store,
		prekeys = &fixture.prekeys,
		config = {state_path = fixture.path, query_timeout = time.Millisecond},
	}

	return fixture
}

private_text_fixture_destroy :: proc(fixture: ^Private_Text_Fixture) {
	wa.state_store_clear(&fixture.store)
	assert(os.remove_all(fixture.directory) == nil)
	delete(fixture.path)
	delete(fixture.directory)
	free(fixture)
}

private_text_outbound_count :: proc(store: ^wa.State_Store) -> int {
	count := 0
	for record in store.records {
		if record.kind == .Outbound_Message {
			count += 1
		}
	}

	return count
}

Private_Text_Probe :: struct {
	inner: test_fixtures.Send_Id_Wire,
	store: ^wa.State_Store,
	id:    string,
	ready: bool,
}

private_text_probe_send :: proc(data: rawptr, source: []u8) -> (int, surf.WebSocket_Error) {
	probe := cast(^Private_Text_Probe)data
	_, found := wa.state_store_get(probe.store, .Outbound_Message, probe.id)
	probe.ready = found

	return test_fixtures.send_id_wire_write(&probe.inner, source)
}

@(test)
private_text_rejects_a_group_jid_and_empty_text :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	revision := fixture.store.revision
	records := len(fixture.store.records)
	for row in ([]struct {
			jid, text: string,
		}{{"123@g.us", "hello"}, {"222:1@s.whatsapp.net", ""}}) {
		id, error := wa.socket_send_private_text(&fixture.socket, row.jid, row.text)
		delete(id)
		testing.expect_value(t, error.kind, .Invalid_Config)
		testing.expect_value(t, fixture.socket.phase, .Online)
		testing.expect_value(t, fixture.socket.sequence, u64(0))
	}

	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, len(fixture.store.records), records)
	testing.expect_value(t, private_text_outbound_count(&fixture.store), 0)
}

@(test)
private_text_existing_session_commits_before_it_writes :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	message_id := "private-text-1"
	group_partial_session_install(&fixture.store, jid)
	// This bucket's privacy token was already issued, so the send is the only write.
	issued: [16]u8
	record, _ := wa.privacy_token_encode(issued[:], {sender_timestamp = time.to_unix_seconds(time.now())})
	assert(wa.state_store_set(&fixture.store, .Privacy_Token, "222@s.whatsapp.net", record).kind == .None)
	probe := Private_Text_Probe {
		store = &fixture.store,
		id = message_id,
	}

	test_fixtures.send_id_wire_connect(&fixture.socket, &probe.inner)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	fixture.socket.websocket.data = &probe
	fixture.socket.websocket.write = message_transport.writer(private_text_probe_send)
	id, error := wa.socket_send_private_text(&fixture.socket, jid, "hello", message_id = message_id)
	defer delete(id)

	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, id, message_id)
	testing.expect(t, probe.ready)
	testing.expect_value(t, fixture.socket.phase, .Online)
	testing.expect_value(t, fixture.socket.sequence, u64(0))
	testing.expect_value(t, private_text_outbound_count(&fixture.store), 1)
	stored, found := wa.state_store_get(&fixture.store, .Outbound_Message, message_id)
	testing.expect(t, found)
	plain: [4096]u8
	written := test_fixtures.send_id_wire_plain(&probe.inner, plain[:])
	testing.expect(t, found && string(stored) == written)
	document, decode_error := wa.binary_node_decode(stored)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, .None)
	testing.expect_value(t, document.root.tag, "message")
	to, has_to := wa.node_attr(document.root, "to")
	testing.expect(t, has_to && to == jid)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "text")
	_, has_category := wa.node_attr(document.root, "category")
	testing.expect(t, !has_category)
	enc := wa.node_child(document.root, "enc")
	testing.expect(t, enc != nil)
	if enc != nil {
		enc_type, _ := wa.node_attr(enc^, "type")
		testing.expect(t, enc_type == "pkmsg" || enc_type == "msg")
	}

	restored: wa.State_Store
	defer wa.state_store_clear(&restored)

	loaded := wa.state_store_load(&restored, fixture.path, fixture.store.identity)
	testing.expect_value(t, loaded.kind, .None)
	durable, durable_found := wa.state_store_get(&restored, .Outbound_Message, message_id)
	testing.expect(t, durable_found && bytes.equal(durable, stored))
}

@(test)
private_text_failed_session_leaves_the_store_unchanged :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	group_partial_session_install(&fixture.store, jid)
	assert(wa.state_store_delete(&fixture.store, .Identity, jid).kind == .None)
	session_before, present := wa.state_store_get(&fixture.store, .Session, jid)
	testing.expect(t, present)
	session_copy := bytes.clone(session_before)
	defer delete(session_copy)

	revision := fixture.store.revision
	records := len(fixture.store.records)
	id, error := wa.socket_send_private_text(&fixture.socket, jid, "hello", message_id = "private-text-miss")
	testing.expect_value(t, error.kind, .Identity_Changed)
	testing.expect_value(t, id, "")
	delete(id)
	testing.expect_value(t, fixture.socket.phase, .Online)
	testing.expect_value(t, fixture.socket.sequence, u64(0))
	testing.expect_value(t, fixture.store.revision, revision)
	testing.expect_value(t, len(fixture.store.records), records)
	testing.expect_value(t, private_text_outbound_count(&fixture.store), 0)
	session_after, found := wa.state_store_get(&fixture.store, .Session, jid)
	_, identity_found := wa.state_store_get(&fixture.store, .Identity, jid)
	testing.expect(t, found && bytes.equal(session_after, session_copy))
	testing.expect(t, !identity_found)
}

@(test)
private_device_reaction_stanza_carries_the_hide_mark :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	group_partial_session_install(&fixture.store, jid)
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&fixture.socket, &wire)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	storage: [256]u8
	n, encode_error := wa.reaction_message_encode(
		storage[:],
		{
			key = {remote_jid = "222@s.whatsapp.net", id = "3EB0QUESTION", has_remote_jid = true, has_id = true},
			has_key = true,
			text = "👍",
			has_text = true,
		},
	)
	assert(encode_error.kind == .None)

	id, error := wa.socket_send_private(&fixture.socket, jid, storage[:n])
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	stored, found := wa.state_store_get(&fixture.store, .Outbound_Message, id)
	testing.expect(t, found)
	_, content_found := wa.state_store_get(&fixture.store, .Outbound_Content, id)
	testing.expect(t, content_found)
	document, decode_error := wa.binary_node_decode(stored)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
	to, _ := wa.node_attr(document.root, "to")
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, to, jid)
	testing.expect_value(t, kind, "reaction")
	enc := wa.node_child(document.root, "enc")
	testing.expect(t, enc != nil)
	if enc != nil {
		hide, _ := wa.node_attr(enc^, "decrypt-fail")
		testing.expect_value(t, hide, "hide")
	}

	missing := wa.Socket_Message {
		participant = jid,
	}

	_, invalid := wa.socket_react(&fixture.socket, &missing)
	testing.expect_value(t, invalid.kind, wa.Socket_Error_Kind.Invalid_Config)
}

@(test)
device_sent_message_wraps_the_payload_and_its_context :: proc(t: ^testing.T) {
	// A conversation (1) beside a messageContextInfo (35).
	payload := transmute([]u8)string("\x0a\x02hi\x9a\x02\x02\x1a\x00")
	wrapped, error := wa.device_sent_message_encode("222@s.whatsapp.net", payload)
	defer delete(wrapped)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	dsm, dsm_count := poll_field(wrapped, 31)
	testing.expect_value(t, dsm_count, 1)
	destination, _ := poll_field(dsm.data, 1)
	inner, _ := poll_field(dsm.data, 2)
	testing.expect_value(t, cast(string)destination.data, "222@s.whatsapp.net")
	testing.expect_value(t, cast(string)inner.data, cast(string)payload)
	context_info, context_count := poll_field(wrapped, 35)
	testing.expect_value(t, context_count, 1)
	testing.expect_value(t, cast(string)context_info.data, "\x1a\x00")

	plain, plain_error := wa.device_sent_message_encode("222@s.whatsapp.net", transmute([]u8)string("\x0a\x02hi"))
	defer delete(plain)

	testing.expect_value(t, plain_error.kind, wa.Socket_Error_Kind.None)
	_, none := poll_field(plain, 35)
	testing.expect_value(t, none, 0)
}

// Message.interactiveMessage (45) holding an empty nativeFlowMessage (6).
NATIVE_FLOW_MESSAGE :: "\xea\x02\x02\x32\x00"

native_flow_biz_expect :: proc(t: ^testing.T, root: wa.Binary_Node) {
	biz := wa.node_child(root, "biz")
	testing.expect(t, biz != nil)
	if biz == nil {
		return
	}

	interactive := wa.node_child(biz^, "interactive")
	testing.expect(t, interactive != nil)
	if interactive == nil {
		return
	}

	kind, _ := wa.node_attr(interactive^, "type")
	version, _ := wa.node_attr(interactive^, "v")
	testing.expect_value(t, kind, "native_flow")
	testing.expect_value(t, version, "1")
	flow := wa.node_child(interactive^, "native_flow")
	testing.expect(t, flow != nil)
	if flow == nil {
		return
	}

	flow_version, _ := wa.node_attr(flow^, "v")
	name, _ := wa.node_attr(flow^, "name")
	testing.expect_value(t, flow_version, "9")
	testing.expect_value(t, name, "mixed")
}

@(test)
native_flow_stanzas_carry_the_biz_child :: proc(t: ^testing.T) {
	flow := transmute([]u8)string(NATIVE_FLOW_MESSAGE)
	// The same message inside a viewOnceMessage (37) wrapper.
	wrapped := transmute([]u8)string("\xaa\x02\x07\x0a\x05\xea\x02\x02\x32\x00")
	// An interactiveMessage with a body (1) and no native flow.
	other := transmute([]u8)string("\xea\x02\x02\x0a\x00")

	testing.expect(t, wa.message_stanza_extras(flow).native_flow)
	testing.expect(t, wa.message_stanza_extras(wrapped).native_flow)
	testing.expect(t, !wa.message_stanza_extras(other).native_flow)
	plain := wa.message_stanza_extras(transmute([]u8)string("\x0a\x02hi"))
	testing.expect_value(t, plain, wa.Stanza_Extras{})

	// Message.reactionMessage (46), Message.encReactionMessage (56), and a
	// reaction inside an ephemeralMessage (40) wrapper.
	for payload in ([]string{"\xf2\x02\x00", "\xc2\x03\x00", "\xc2\x02\x05\x0a\x03\xf2\x02\x00"}) {
		extras := wa.message_stanza_extras(transmute([]u8)payload)
		testing.expect(t, extras.reaction)
		testing.expect_value(t, wa.stanza_extras_type(extras), "reaction")
	}

	// Other stanzas keep the enc node without the hide attribute.
	text_wire, text_error := wa.socket_group_stanza_wire(
		"123@g.us",
		"lid",
		"",
		"3EB0TEXT",
		[]u8{1},
		nil,
		nil,
		false,
		plain,
	)
	defer delete(text_wire)

	testing.expect_value(t, text_error.kind, wa.Socket_Error_Kind.None)
	text_document, text_decode := wa.binary_node_decode(text_wire)
	defer wa.binary_document_destroy(&text_document)

	testing.expect_value(t, text_decode.kind, wa.Binary_Node_Error_Kind.None)
	text_enc := wa.node_child(text_document.root, "enc")
	testing.expect(t, text_enc != nil)
	if text_enc != nil {
		_, has_hide := wa.node_attr(text_enc^, "decrypt-fail")
		testing.expect(t, !has_hide)
	}

	wire, e := wa.socket_group_stanza_wire(
		"123@g.us",
		"lid",
		"",
		"3EB0BUTTONS",
		[]u8{1},
		[]u8{9},
		nil,
		true,
		wa.message_stanza_extras(wrapped),
	)
	defer delete(wire)

	testing.expect_value(t, e.kind, wa.Socket_Error_Kind.None)
	document, decode_error := wa.binary_node_decode(wire)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "text")
	testing.expect(t, wa.node_child(document.root, "device-identity") != nil)
	native_flow_biz_expect(t, document.root)
}

@(test)
private_native_flow_stanza_carries_the_biz_child :: proc(t: ^testing.T) {
	fixture := private_text_fixture()
	defer private_text_fixture_destroy(fixture)

	jid := "222:1@s.whatsapp.net"
	group_partial_session_install(&fixture.store, jid)
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&fixture.socket, &wire)
	defer wa.frame_transport_clear(&fixture.socket.client.frames)

	flow := transmute([]u8)string(NATIVE_FLOW_MESSAGE)
	id, error := wa.socket_send_private(&fixture.socket, jid, flow)
	defer delete(id)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	stored, found := wa.state_store_get(&fixture.store, .Outbound_Message, id)
	testing.expect(t, found)
	document, decode_error := wa.binary_node_decode(stored)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "text")
	native_flow_biz_expect(t, document.root)
}

// Hosted (business API) devices live on the hosted servers and take no sender
// key distribution, so group sends leave them out; private sends address them
// on the hosted servers.
@(test)
group_device_fanout_leaves_hosted_devices_out :: proc(t: ^testing.T) {
	storage := []wa.Remote_Device {
		{user_jid = "15550001@s.whatsapp.net", id = 0},
		{user_jid = "15550001@s.whatsapp.net", id = 99, is_hosted = true},
		{user_jid = "15550001@s.whatsapp.net", id = 2},
	}

	for skip in ([]bool{true, false}) {
		devices := make([dynamic]string)
		defer {
			for device in devices {
				delete(device)
			}

			delete(devices)
		}

		error := wa.socket_group_devices_append(
			storage,
			&devices,
			"15559999@s.whatsapp.net",
			"",
			false,
			skip_hosted = skip,
		)
		testing.expect_value(t, error.kind, .None)

		if skip {
			testing.expect_value(t, len(devices), 2)
			testing.expect(t, !slice.contains(devices[:], "15550001:99@s.whatsapp.net"))
		} else {
			testing.expect_value(t, len(devices), 3)
			testing.expect(t, slice.contains(devices[:], "15550001:99@hosted"))
			testing.expect(t, !slice.contains(devices[:], "15550001:99@s.whatsapp.net"))
		}
	}
}

// A hosted device is addressed on the hosted servers on the wire (AD_JID
// domain 128 or 129), while its Signal session stays under the address
// inbound stanzas decode to, so both directions share one session.
@(test)
private_fanout_addresses_hosted_devices_on_hosted_servers :: proc(t: ^testing.T) {
	cases := [?]struct {
		user, wire, canonical: string,
		domain:                u8,
	} {
		{"15550001@s.whatsapp.net", "15550001:99@hosted", "15550001:99@s.whatsapp.net", 128},
		{"15550001@lid", "15550001:99@hosted.lid", "15550001:99@lid", 129},
	}

	for c in cases {
		fixture := private_text_fixture()
		defer private_text_fixture_destroy(fixture)

		buffer: [128]u8
		jid, jid_error := wa.remote_device_jid(buffer[:], {user_jid = c.user, id = 99, is_hosted = true})
		testing.expect_value(t, jid_error.kind, wa.Device_Error_Kind.None)
		testing.expect_value(t, jid, c.wire)
		address, address_error := wa.socket_signal_address(&fixture.socket, jid)
		testing.expect_value(t, address_error.kind, wa.Socket_Error_Kind.None)
		testing.expect_value(t, address, c.canonical)
		delete(address)

		group_partial_session_install(&fixture.store, c.canonical)
		session_before, _ := wa.state_store_get(&fixture.store, .Session, c.canonical)
		before := slice.clone(session_before)
		defer delete(before)

		candidate: wa.State_Store
		defer wa.state_store_clear(&candidate)

		testing.expect_value(t, wa.socket_store_clone(&candidate, &fixture.store).kind, wa.Socket_Error_Kind.None)
		staged := wa.Socket {
			store = &candidate,
		}

		devices := []string{jid}
		padded := []u8{1, 2, 3, 4, 5, 6, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8}
		part, error := wa.socket_group_participants_prepare(&fixture.socket, &staged, devices, padded, "")
		testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
		defer wa.socket_group_participants_destroy(&part)

		if error.kind != .None {
			continue
		}

		participant, _ := wa.node_attr(part.participant_nodes[0], "jid")
		testing.expect_value(t, participant, c.wire)
		session_after, found := wa.state_store_get(&candidate, .Session, c.canonical)
		testing.expect(t, found && !bytes.equal(session_after, before))
		_, wire_keyed := wa.state_store_get(&candidate, .Session, c.wire)
		testing.expect(t, !wire_keyed)
		encoded: [4096]u8
		attrs := []wa.Binary_Node_Attribute{{"jid", c.wire}}
		size, encode_error := wa.binary_node_encode(encoded[:], {tag = "to", attrs = attrs})
		testing.expect_value(t, encode_error.kind, wa.Binary_Node_Error_Kind.None)
		ad_jid := []u8{u8(wa.Binary_Tag.AD_JID), c.domain, 99}
		testing.expect(t, bytes.contains(encoded[:size], ad_jid))
		document, decode_error := wa.binary_node_decode(encoded[:size])
		testing.expect_value(t, decode_error.kind, wa.Binary_Node_Error_Kind.None)
		defer wa.binary_document_destroy(&document)

		inbound, _ := wa.node_attr(document.root, "jid")
		testing.expect_value(t, inbound, c.domain == 128 ? "15550001:99@s.whatsapp.net" : "15550001:99@lid")
	}
}

// Media kinds both upstreams agree on go out with type="media", including
// inside a view-once wrapper. Text, reactions and polls keep their types.
@(test)
media_messages_use_the_media_stanza_type :: proc(t: ^testing.T) {
	image := []u8{0x1a, 0x00}
	document_message := []u8{0x3a, 0x00}
	// viewOnceMessage (37) holding FutureProofMessage.message (1) = image.
	wrapped := []u8{0xaa, 0x02, 0x04, 0x0a, 0x02, 0x1a, 0x00}
	text := []u8{0x0a, 0x02, 'h', 'i'}
	// reactionMessage (46) wins over an image beside it.
	reaction := []u8{0xf2, 0x02, 0x00, 0x1a, 0x00}
	cases := [?]struct {
		protobuf: []u8,
		type:     string,
	} {
		{image, "media"},
		{document_message, "media"},
		{wrapped, "media"},
		{text, "text"},
		{reaction, "reaction"},
	}

	for c in cases {
		testing.expect_value(t, wa.stanza_extras_type(wa.message_stanza_extras(c.protobuf)), c.type)
	}

	// A group image names its media type on the skmsg as well.
	extras := wa.message_stanza_extras(image)
	extras.media_type = "image"
	wire, error := wa.socket_group_stanza_wire("123@g.us", "lid", "", "3EB0IMAGE", []u8{1}, nil, nil, false, extras)
	defer delete(wire)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	document, decode := wa.binary_node_decode(wire)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, decode.kind, wa.Binary_Node_Error_Kind.None)
	kind, _ := wa.node_attr(document.root, "type")
	testing.expect_value(t, kind, "media")
	skmsg := wa.node_child(document.root, "enc")
	testing.expect(t, skmsg != nil)
	if skmsg != nil {
		media_type, _ := wa.node_attr(skmsg^, "mediatype")
		testing.expect_value(t, media_type, "image")
	}
}

@(test)
group_recipients_name_people_and_match_their_other_address :: proc(t: ^testing.T) {
	store: wa.State_Store
	identity: [32]u8
	identity[0] = 1
	assert(wa.state_store_init(&store, identity).kind == .None)
	defer wa.state_store_clear(&store)

	list, error := wa.group_recipients_encode(
		[]string{"111@s.whatsapp.net", "111:2@s.whatsapp.net", "777@lid", "777:3@lid", "88@c.us"},
	)
	defer delete(list)

	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, list, "p111 l777 p88")
	testing.expect(t, wa.group_recipient_listed(&store, list, "111:9@s.whatsapp.net"))
	testing.expect(t, wa.group_recipient_listed(&store, list, "777:4@lid"))
	// The same digits on the other server, or part of a listed number.
	for stranger in ([]string{"111:1@lid", "777@s.whatsapp.net", "11@s.whatsapp.net", "1111@s.whatsapp.net", "bad"}) {
		testing.expectf(t, !wa.group_recipient_listed(&store, list, stranger), "%s", stranger)
	}

	testing.expect(t, !wa.group_recipient_listed(&store, "", "111@s.whatsapp.net"))

	// 555 was sent the message as 777@lid and asks under the phone number.
	testing.expect(t, !wa.group_recipient_listed(&store, list, "555:1@s.whatsapp.net"))
	assert(wa.state_store_set(&store, .LID_Mapping, "pn:555@s.whatsapp.net", transmute([]u8)string("777@lid")).kind == .None)
	testing.expect(t, wa.group_recipient_listed(&store, list, "555:1@s.whatsapp.net"))

	bad, bad_error := wa.group_recipients_encode([]string{"111@s.whatsapp.net", "123@g.us"})
	testing.expect(t, bad == "" && bad_error.kind == .Invalid_Config)
}
