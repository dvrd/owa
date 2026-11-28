package whatsapp_test

import test_fixtures "../../fixtures/client"
import "core:mem"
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
