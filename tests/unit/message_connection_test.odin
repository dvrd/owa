package whatsapp_test

import "core:testing"
import "shared:async"
import "shared:surf"
import wa "shared:whatsapp"

@(test)
transport_runtime_acquire_starts_and_zero_workers_fail :: proc(t: ^testing.T) {
	owner, err := wa.transport_runtime_acquire()
	testing.expect(t, owner != nil)
	testing.expect_value(t, err.kind, .None)
	if owner != nil {
		testing.expect(t, owner.runtime.scheduler.started)
		testing.expect_value(t, owner.owners, 1)
		wa.transport_runtime_release(owner)
	}

	idle: async.Runtime
	zero := async.init(&idle, {workers = 0, task_capacity = 16, io_capacity = 32})
	testing.expect(t, zero != nil)

	started: async.Runtime
	init_error := async.init(&started, {workers = 1, task_capacity = 16, io_capacity = 32})
	testing.expect(t, init_error == nil)
	if init_error == nil {
		start_error := async.start(&started)
		testing.expect(t, start_error == nil)
		destroy_error := async.destroy(&started)
		testing.expect(t, destroy_error == nil)
	}
}

@(test)
message_connection_closes_the_owner_once :: proc(t: ^testing.T) {
	state: u16
	conn := wa.Message_Connection {
		phase = .Open,
		data = &state,
		close = proc(data: rawptr, code: u16) -> surf.WebSocket_Error {
			value := cast(^u16)data
			assert(value^ == 0)
			value^ = code
			return {}
		},
	}

	testing.expect_value(t, wa.message_connection_close(&conn, 1008).kind, .None)
	testing.expect_value(t, wa.message_connection_close(&conn).kind, .None)
	testing.expect_value(t, state, u16(1008))
}
