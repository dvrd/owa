package whatsapp_test

import "core:bytes"
import "core:mem"
import "core:strings"
import "core:testing"
import test_fixtures "../fixtures/client"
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
		wa.socket_group_outbound_commit(&fixture.socket, "123@g.us", "document", "stable-id", buffer[:count], transmute([]u8)string("original media wire")).kind ==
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
