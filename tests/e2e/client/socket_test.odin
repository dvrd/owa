package whatsapp_test

import wire_frames "../../fixtures/message_transport"
import test_fixtures "../../fixtures/client"
import "core:crypto"
import "core:crypto/x25519"
import "core:encoding/hex"
import "core:fmt"
import "core:testing"
import "core:time"
import "shared:async"
import "shared:surf"
import ws "shared:async/websocket"
import wa "shared:whatsapp"

// Fixed handshake transcript with an intermediate certificate and no leaf.
SOCKET_CERT_TEST_HELLO ::
	"1a6c0a20883186b800b41d5cf0429695da9b3cc4f328ebcd184a6e482" +
	"fa578c103f06c7712305c99cd811daad2ae49577362c2af503eb36b54716c7e191e196f5da974163" +
	"e0d243675d84f8e03ca39d132d2469772261a16f2adf7b37369f19e094e3d124227e1f7b467fe4812a0"

Socket_Cert_Test :: struct {
	t:                               ^testing.T,
	input, output:                   []u8,
	read_at, written, closed, calls: int,
	reject:                          bool,
}

socket_cert_test_read :: proc(data: rawptr, dst: []u8) -> (int, surf.WebSocket_Error) {
	state := cast(^Socket_Cert_Test)data
	n := min(len(dst), len(state.input) - state.read_at, 5)
	copy(dst[:n], state.input[state.read_at:][:n])
	state.read_at += n

	if n == 0 {
		return 0, {kind = .Peer_Closed}
	}

	return n, {}
}

socket_cert_test_write :: proc(data: rawptr, src: []u8) -> (int, surf.WebSocket_Error) {
	state := cast(^Socket_Cert_Test)data
	n := min(len(src), len(state.output) - state.written)
	copy(state.output[state.written:][:n], src[:n])
	state.written += n

	return n, {}
}

socket_cert_test_close :: proc(data: rawptr, _: u16) -> surf.WebSocket_Error {
	state := cast(^Socket_Cert_Test)data
	state.closed += 1

	return {}
}

socket_cert_test_verify :: proc(payload: []u8, server_static: [32]u8) -> wa.Certificate_Error {
	state := cast(^Socket_Cert_Test)context.user_ptr
	state.calls += 1
	chain, error := wa.cert_chain_decode(payload)
	testing.expect_value(state.t, error, .None)
	testing.expect(state.t, chain.has_intermediate && chain.intermediate.has_details)
	key := server_static
	testing.expect_value(state.t, crypto.is_zero_constant_time(key[:]), 0)

	return state.reject ? .Rejected : .None
}

socket_cert_test_init :: proc(
	socket: ^wa.Socket,
	auth: ^wa.Auth_State,
	state: ^Socket_Cert_Test,
	verify: wa.Certificate_Verifier,
) {
	for &byte, index in auth.credentials.noise_private {
		byte = u8(index + 65)
	}

	socket.auth = auth
	socket.websocket = {
		phase = .Open,
		max_message_bytes = 1024,
		data = state,
		read = wire_frames.reader(socket_cert_test_read),
		write = wire_frames.writer(socket_cert_test_write),
		close = socket_cert_test_close,
	}

	settings := wa.Socket_Config {
		verify_certificate = verify,
	}

	// This initialized-transport boundary also runs after socket_connect dials.
	testing.expect_value(state.t, wa.socket_client_init(socket, settings).kind, .None)
	// Only test entropy is replaced, before I/O, to match the independent responder.
	wa.noise_clear(&socket.client.noise)
	for &byte, index in socket.client.ephemeral_private {
		byte = u8(index + 1)
	}

	x25519.scalarmult_basepoint(socket.client.ephemeral_public[:], socket.client.ephemeral_private[:])
	testing.expect_value(state.t, wa.noise_init(&socket.client.noise, socket.client.ephemeral_public), .None)
}

socket_cert_test_frames :: proc(output: []u8) -> int {
	count, at := 0, 0

	for _ in 0 ..< 4 {
		if at == len(output) {
			return count
		}

		header, used, error := ws.frame_header_decode(output[at:], true)
		assert(error == .None)
		at += used + int(header.payload_length)
		assert(at <= len(output))
		count += 1
	}

	panic("unexpected handshake frame count")
}

socket_cert_test_case :: proc(t: ^testing.T, verify: wa.Certificate_Verifier, expected: wa.Certificate_Error) {
	hello, decode_error := hex.decode(transmute([]u8)string(SOCKET_CERT_TEST_HELLO))
	assert(decode_error == nil)
	defer delete(hello)

	input, output: [1024]u8
	// One unmasked binary WebSocket message containing one WhatsApp envelope.
	assert(len(hello) + 3 < 126)
	input[0], input[1], input[4] = 0x82, u8(len(hello) + 3), u8(len(hello))
	copy(input[5:], hello)
	state := Socket_Cert_Test {
		t      = t,
		input  = input[:5 + len(hello)],
		output = output[:],
		reject = expected == .Rejected,
	}

	previous := context.user_ptr
	context.user_ptr = &state
	defer context.user_ptr = previous

	socket: wa.Socket
	auth: wa.Auth_State

	socket_cert_test_init(&socket, &auth, &state, verify)
	defer {
		wa.client_close(&socket.client)
		wa.auth_state_clear(&auth)
	}

	result := wa.client_handshake(&socket.client, nil)
	expected_calls := verify == nil ? 0 : 1
	testing.expect_value(t, state.calls, expected_calls)

	if expected != .None {
		testing.expect_value(t, result.kind, .Certificate_Rejected)
		testing.expect_value(t, result.certificate, expected)

		testing.expect_value(t, socket.client.phase, .Failed)
		testing.expect_value(t, state.closed, 1)
		testing.expect_value(t, socket_cert_test_frames(output[:state.written]), 1)
		before := state.written
		testing.expect_value(t, wa.client_handshake(&socket.client, nil).kind, .Certificate_Rejected)
		testing.expect_value(t, state.written, before)
		testing.expect_value(t, state.calls, expected_calls)
	} else {
		testing.expect_value(t, result.kind, .None)
		testing.expect_value(t, socket.client.phase, .Noise_Ready)
		testing.expect_value(t, socket_cert_test_frames(output[:state.written]), 2)
	}
}

@(test)
socket_certificate_handshake_uses_custom_verifier_result :: proc(t: ^testing.T) {
	socket_cert_test_case(t, socket_cert_test_verify, .None)
	socket_cert_test_case(t, socket_cert_test_verify, .Rejected)
}

@(test)
socket_certificate_nil_default_rejects_synthetic_issuer_only_chain :: proc(t: ^testing.T) {
	socket_cert_test_case(t, nil, .Missing_Leaf)
}

@(test)
query_deadline_preserves_partial_noise_envelopes :: proc(t: ^testing.T) {
	for split in ([2]int{2, 7}) {
		for disconnect in ([2]bool{false, true}) {
			peer := send_peer_new()
			defer send_peer_destroy(peer)

			send_peer_enqueue(peer, {tag = "iq", attrs = {{"type", "result"}, {"id", "synthetic"}}})
			assert(!peer.failed && peer.input[1] < 126)
			wire: [128]u8
			size := copy(wire[:], peer.input[2:])
			clear(&peer.input)
			frame: [132]u8
			n := send_peer_server_frame(frame[:], wire[:split])
			append(&peer.input, ..frame[:n])
			send_peer_use_pipe(peer)
			send_peer_announce(peer)

			_, expired := wa.socket_receive_wire(&peer.socket, time.time_add(time.now(), 50 * time.Millisecond))
			testing.expect_value(t, expired.kind, .Query_Timeout)
			testing.expect_value(t, peer.socket.phase, .Online)
			testing.expect_value(t, peer.socket.client.frames.header_used, min(split, 3))
			testing.expect_value(t, peer.socket.client.frames.payload_used, max(0, split - 3))

			if !disconnect {
				n = send_peer_server_frame(frame[:], wire[split:size])
				append(&peer.input, ..frame[:n])
			}

			send_peer_announce(peer)
			event, err := wa.socket_receive_wire(&peer.socket, time.time_add(time.now(), time.Second))
			if disconnect {
				testing.expect_value(t, err.kind, .Session_Failed)
				testing.expect_value(t, err.session.client.transport.kind, .Truncated_Envelope)
				testing.expect_value(t, peer.socket.phase, .Failed)
			} else {
				testing.expect_value(t, err.kind, .None)
				testing.expect_value(t, event.node.tag, "iq")
				testing.expect_value(t, peer.socket.phase, .Online)
			}
		}
	}
}

// Records the deadline each transport callback receives from the socket.
// context.user_ptr carries the watch, so the peer stays the callbacks' data.
Deadline_Watch :: struct {
	read:                            wire_frames.Read,
	write:                           wire_frames.Write,
	write_delay:                     time.Duration,
	write_deadlines, read_deadlines: [dynamic]time.Time,
	// The socket's history deadline as each callback saw it.
	history_deadlines:               [dynamic]time.Time,
	// Clock readings around the first write.
	write_entered, write_returned:   time.Time,
}

deadline_watch_install :: proc(watch: ^Deadline_Watch, peer: ^Send_Peer) {
	watch.read = peer.socket.websocket.read
	watch.write = peer.socket.websocket.write
	peer.socket.websocket.read = deadline_watch_read
	peer.socket.websocket.write = deadline_watch_write
}

deadline_watch_reset :: proc(watch: ^Deadline_Watch) {
	clear(&watch.write_deadlines)
	clear(&watch.read_deadlines)
	clear(&watch.history_deadlines)
}

deadline_watch_destroy :: proc(watch: ^Deadline_Watch) {
	delete(watch.write_deadlines)
	delete(watch.read_deadlines)
	delete(watch.history_deadlines)
}

deadline_watch_write :: proc(data: rawptr, payload: []u8, deadline: time.Time) -> surf.WebSocket_Error {
	watch := cast(^Deadline_Watch)context.user_ptr
	peer := cast(^Send_Peer)data
	entered := time.now()
	append(&watch.write_deadlines, deadline)
	append(&watch.history_deadlines, peer.socket.history_deadline)
	err := watch.write(data, payload, deadline)
	time.sleep(watch.write_delay)

	if len(watch.write_deadlines) == 1 {
		watch.write_entered = entered
		watch.write_returned = time.now()
	}

	return err
}

deadline_watch_read :: proc(
	data: rawptr,
	dst: []u8,
	deadline: time.Time,
) -> (
	async.WS_Message_Kind,
	int,
	surf.WebSocket_Error,
) {
	watch := cast(^Deadline_Watch)context.user_ptr
	peer := cast(^Send_Peer)data
	append(&watch.read_deadlines, deadline)
	append(&watch.history_deadlines, peer.socket.history_deadline)

	return watch.read(data, dst, deadline)
}

// The peer answers a media-connection IQ with a result carrying the same ID.
DEADLINE_QUERY :: wa.Binary_Node {
	tag = "iq",
	attrs = {{"id", "deadline"}, {"type", "set"}, {"xmlns", "w:m"}, {"to", "s.whatsapp.net"}},
}

@(test)
ordinary_query_starts_a_fresh_response_interval_after_a_slow_write :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	watch := Deadline_Watch{write_delay = 20 * time.Millisecond}
	defer deadline_watch_destroy(&watch)

	deadline_watch_install(&watch, peer)
	previous := context.user_ptr
	context.user_ptr = &watch
	defer context.user_ptr = previous

	timeout := peer.socket.config.query_timeout
	document, err := wa.socket_query(&peer.socket, DEADLINE_QUERY)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, err.kind, wa.Socket_Error_Kind.None)
	testing.expect(t, !peer.failed && peer.socket.phase == .Online)
	id, _ := wa.node_attr(document.root, "id")
	testing.expect_value(t, id, "deadline")

	if !testing.expect(t, len(watch.write_deadlines) == 1 && len(watch.read_deadlines) >= 1) {
		return
	}

	write, read := watch.write_deadlines[0], watch.read_deadlines[0]
	// The write interval starts before the write. The response interval starts
	// after it returns, so the whole query may wait up to two intervals.
	testing.expect(t, time.diff(watch.write_entered, write) <= timeout)
	testing.expect(t, time.diff(watch.write_returned, read) >= timeout)
	testing.expect(t, read._nsec > write._nsec)

	for deadline in watch.read_deadlines {
		testing.expect_value(t, deadline, read)
	}

	for seen in watch.history_deadlines {
		testing.expect_value(t, seen, time.Time{})
	}
}

@(test)
ordinary_response_timeout_fails_the_socket :: proc(t: ^testing.T) {
	peer := send_peer_new()
	defer send_peer_destroy(peer)

	// The peer queues its reply but never announces it on the idle pipe.
	send_peer_use_pipe(peer)
	peer.socket.config.query_timeout = 50 * time.Millisecond
	document, err := wa.socket_query(&peer.socket, DEADLINE_QUERY)
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, err.kind, wa.Socket_Error_Kind.Query_Timeout)
	testing.expect(t, !peer.failed)
	testing.expect_value(t, peer.socket.phase, wa.Socket_Phase.Failed)
	testing.expect_value(t, peer.socket.last_error.kind, wa.Socket_Error_Kind.Query_Timeout)
}

// Returns the only stanza written since the wire was last cleared, then clears it.
offline_written :: proc(f: ^test_fixtures.Negative_Ack_Fixture, wire: ^test_fixtures.Send_Id_Wire) -> (string, bool) {
	if wire.used == 0 {
		return "", false
	}

	plain: [2048]u8
	encoded := test_fixtures.send_id_wire_plain(wire, plain[:])
	document, decode := wa.binary_node_decode(transmute([]u8)encoded)
	assert(decode.kind == .None)
	defer wa.binary_document_destroy(&document)

	batch, found := wa.pairing_node_child(document.root, "offline_batch")
	count := ""
	if found {
		count, _ = wa.node_attr(batch^, "count")
	}

	wire.used = 0
	f.socket.client.noise.write_counter = 0

	return count, document.root.tag == "ib" && found
}

@(test)
socket_offline_catchup_requests_batches_until_end_marker :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	preview := []wa.Binary_Node{{tag = "offline_preview", attrs = {{"count", "250"}}}}
	testing.expect_value(t, wa.socket_control_node(&f.socket, {tag = "ib", content = preview}).kind, .None)
	count, requested := offline_written(f, &wire)
	testing.expect(t, requested && count == "100", "offline_preview requests the first batch")

	// A full batch asks for the next one at once.
	stanza := wa.Binary_Node {
		tag   = "message",
		attrs = {{"id", "offline-1"}, {"offline", "1"}},
	}

	for _ in 0 ..< wa.OFFLINE_BATCH_SIZE - 1 {
		testing.expect_value(t, wa.socket_offline_note(&f.socket, stanza).kind, .None)
	}

	testing.expect_value(t, wire.used, 0)
	testing.expect_value(t, wa.socket_offline_note(&f.socket, stanza).kind, .None)
	_, requested = offline_written(f, &wire)
	testing.expect(t, requested, "the 100th offline stanza requests the next batch")

	// A shorter batch is asked for once no offline stanza arrived for the debounce.
	testing.expect_value(t, wa.socket_offline_note(&f.socket, stanza).kind, .None)
	live := wa.Binary_Node {
		tag   = "message",
		attrs = {{"id", "live-1"}},
	}

	testing.expect_value(t, wa.socket_offline_note(&f.socket, live).kind, .None)
	testing.expect_value(t, f.socket.offline_received, 1)
	now := f.socket.offline_last
	f.socket.session = {
		client = &f.socket.client,
		auth = &f.auth,
		phase = .Login_Accepted,
		config = {keepalive_interval = time.Hour},
		last_received = now,
		next_ping = time.time_add(now, time.Hour),
	}

	f.socket.last_prune = now
	_, tick := wa.socket_tick(&f.socket, time.time_add(now, wa.OFFLINE_BATCH_DEBOUNCE - time.Millisecond))
	testing.expect_value(t, tick.kind, .None)
	testing.expect_value(t, wire.used, 0)
	_, tick = wa.socket_tick(&f.socket, time.time_add(now, wa.OFFLINE_BATCH_DEBOUNCE))
	testing.expect_value(t, tick.kind, .None)
	_, requested = offline_written(f, &wire)
	testing.expect(t, requested, "a quiet partial batch requests the next one")
	_, tick = wa.socket_tick(&f.socket, time.time_add(now, time.Second))
	testing.expect_value(t, tick.kind, .None)
	testing.expect_value(t, wire.used, 0)

	// The end marker stops the catch-up.
	end := []wa.Binary_Node{{tag = "offline", attrs = {{"count", "201"}}}}
	testing.expect_value(t, wa.socket_control_node(&f.socket, {tag = "ib", content = end}).kind, .None)
	testing.expect(t, !f.socket.offline_catchup)

	for _ in 0 ..< wa.OFFLINE_BATCH_SIZE {
		testing.expect_value(t, wa.socket_offline_note(&f.socket, stanza).kind, .None)
	}

	testing.expect_value(t, wire.used, 0)
	wa.socket_close(&f.socket)
}

@(test)
socket_encrypt_count_notification_uploads_prekeys_at_any_count :: proc(t: ^testing.T) {
	for value in ([]string{"3", "20", "812"}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		credentials, credentials_error := wa.device_credentials_generate()
		assert(credentials_error == .None)
		f.auth.credentials = credentials
		defer wa.device_credentials_clear(&f.auth.credentials)

		assert(wa.prekey_store_init(&f.prekeys, &f.auth.credentials).kind == .None)
		defer wa.prekey_store_clear(&f.prekeys)

		prekey_path := fmt.aprintf("%s/prekeys", f.directory)
		defer delete(prekey_path)

		f.socket.config.prekey_path = prekey_path
		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		count := []wa.Binary_Node{{tag = "count", attrs = {{"value", value}}}}
		notification := wa.Binary_Node {
			tag     = "notification",
			attrs   = {{"type", "encrypt"}, {"from", "s.whatsapp.net"}, {"id", "prekey-low"}},
			content = count,
		}

		error := wa.socket_control_node(&f.socket, notification)
		testing.expectf(t, error.kind == .None, "count %s: %v", value, error)
		testing.expectf(t, f.socket.provision_stage == .Upload, "count %s must start an upload", value)
		testing.expect(t, wire.used > 0)
		wa.socket_close(&f.socket)
	}
}

// Keys leave the store only once a peer uses them. A refill that cannot fit
// is skipped, and the connection stays open.
@(test)
socket_encrypt_count_notification_skips_refill_when_store_full :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	credentials, credentials_error := wa.device_credentials_generate()
	assert(credentials_error == .None)
	f.auth.credentials = credentials
	defer wa.device_credentials_clear(&f.auth.credentials)

	assert(wa.prekey_store_init(&f.prekeys, &f.auth.credentials).kind == .None)
	defer wa.prekey_store_clear(&f.prekeys)

	for _ in 0 ..< wa.MAX_STORED_PREKEYS / wa.MAX_PREKEY_UPLOAD_COUNT {
		assert(wa.prekey_store_generate(&f.prekeys, wa.MAX_PREKEY_UPLOAD_COUNT).kind == .None)
	}

	// Published keys are not reused for an upload, so a refill must generate.
	for &key in f.prekeys.keys[:f.prekeys.count] {
		key.status = .Published
	}

	prekey_path := fmt.aprintf("%s/prekeys", f.directory)
	defer delete(prekey_path)

	f.socket.config.prekey_path = prekey_path
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	count := []wa.Binary_Node{{tag = "count", attrs = {{"value", "4"}}}}
	notification := wa.Binary_Node {
		tag     = "notification",
		attrs   = {{"type", "encrypt"}, {"from", "s.whatsapp.net"}, {"id", "prekey-low"}},
		content = count,
	}

	error := wa.socket_control_node(&f.socket, notification)
	testing.expectf(t, error.kind == .None, "%v", error)
	testing.expect_value(t, f.socket.provision_stage, .None)
	testing.expect_value(t, f.socket.phase, .Online)
	testing.expect_value(t, wire.used, 0)
	testing.expect_value(t, f.prekeys.count, wa.MAX_STORED_PREKEYS)
	wa.socket_close(&f.socket)
}
