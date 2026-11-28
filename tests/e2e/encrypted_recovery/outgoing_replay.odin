package main

import wire_frames "../../fixtures/message_transport"
import "core:bytes"
import "core:fmt"
import "core:strings"
import "shared:surf"
import ws "shared:async/websocket"
import wa "shared:whatsapp"

// A seeded schedule of one group send through the production Socket: storage
// failure, first commit, duplicate submission, interrupted writes, ACK and
// reopening the snapshot from disk. The seed chooses only which legal step
// comes next. Signal and sender-key randomness stay the production generators,
// so a trace names logical outcomes and never ciphertext bytes.

REPLAY_RANDOM_STEPS :: 10
REPLAY_FINISH_STEPS :: 6

Replay_Write :: enum {
	Delivered,
	Lost_Before_Wire,
	Lost_After_Wire,
}

// Each targeted event needs at least one witness across the seed set.
Replay_Event :: enum {
	Storage_Failure,
	First_Commit,
	Duplicate_Submission,
	Write_Lost_Before_Wire,
	Write_Lost_After_Wire,
	Ack,
	Reopen_Before_Commit,
	Reopen_With_Pending,
	Reopen_After_Ack,
}

REPLAY_ALL_EVENTS :: bit_set[Replay_Event] {
	.Storage_Failure,
	.First_Commit,
	.Duplicate_Submission,
	.Write_Lost_Before_Wire,
	.Write_Lost_After_Wire,
	.Ack,
	.Reopen_Before_Commit,
	.Reopen_With_Pending,
	.Reopen_After_Ack,
}

// What the caller and the durable snapshot must show, tracked independently of
// the Socket. Nothing here is read back from production state.
Replay_Model :: struct {
	online:         bool,
	committed:      bool,
	pending:        bool,
	acked:          bool,
	// The stanza reached the peer on the current connection.
	delivered_here: bool,
	acks:           int,
	escaped:        int,
}

Replay_Run :: struct {
	seed, random:   u64,
	directory:      string,
	f:              ^Fixture,
	peer:           ^Socket_Recovery,
	model:          Replay_Model,
	write:          Replay_Write,
	// The peer's side of the current connection's Noise transport.
	receiver:       wa.Noise_State,
	// Inner stanza of the first committed send, and of the latest one to escape.
	first, latest:  []u8,
	escaped:        int,
	acks_observed:  int,
	storage_faults: int,
	witnessed:      bit_set[Replay_Event],
	trace:          strings.Builder,
	failure:        string,
}

replay_next :: proc(run: ^Replay_Run, limit: int) -> int {
	// SplitMix64. Scheduling only; never a source of key material.
	run.random += 0x9e3779b97f4a7c15
	z := run.random
	z = (z ~ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ~ (z >> 27)) * 0x94d049bb133111eb
	z ~= z >> 31

	return int(z % u64(limit))
}

replay_expect :: proc(run: ^Replay_Run, ok: bool, format: string, args: ..any) -> bool {
	if !ok && run.failure == "" {
		run.failure = fmt.aprintf(format, ..args)
	}

	return ok && run.failure == ""
}

replay_note :: proc(run: ^Replay_Run, event: Replay_Event, format: string, args: ..any) {
	run.witnessed += {event}
	fmt.sbprintf(&run.trace, format, ..args)
	strings.write_byte(&run.trace, '\n')
}

// Stand in for the peer's socket: decrypt the transport frame with this
// connection's receive state and keep the inner stanza.
replay_write :: proc(data: rawptr, src: []u8) -> (int, surf.WebSocket_Error) {
	run := cast(^Replay_Run)context.user_ptr

	if run.write == .Lost_Before_Wire {
		return 0, {kind = .IO_Failed}
	}

	packet := make([]u8, len(src))
	defer delete(packet)

	copy(packet, src)
	header, offset, decoded := ws.frame_header_decode(packet, true)
	assert(decoded == .None && offset + int(header.payload_length) == len(packet))
	payload := packet[offset:]
	ws.mask_payload(payload, header.masking_key)
	encrypted, consumed, framed := wa.frame_decode(payload)
	assert(framed == .None && consumed == len(payload))
	plain: [8192]u8
	count, decrypted := wa.noise_decrypt(&run.receiver, plain[:], encrypted)
	assert(decrypted == .None)
	delete(run.latest)
	run.latest = make([]u8, count)
	copy(run.latest, plain[:count])
	run.escaped += 1

	if run.write == .Lost_After_Wire {
		return len(src), {kind = .IO_Failed}
	}

	return len(src), {}
}

replay_open :: proc(run: ^Replay_Run, initialize: bool) {
	run.f = fixture_open(run.directory, initialize)
	run.peer = socket_recovery_attach(run.f, run.directory, "replay", true)
	run.peer.socket.websocket.write = wire_frames.writer(replay_write)
	wa.noise_clear(&run.receiver)
	run.receiver = {
		phase = .Transport,
	}

	if initialize {
		socket_recovery_prepare(run.f, run.peer)
	} else {
		loaded := wa.prekey_store_load(run.peer.prekey_path, &run.f.prekeys, &run.peer.auth.credentials)
		assert(loaded.kind == .None)
	}

	run.model.online = true
	run.model.delivered_here = false
}

replay_close :: proc(run: ^Replay_Run) {
	if run.peer != nil {
		socket_recovery_close(run.peer)
		fixture_close(run.f)
		run.peer, run.f = nil, nil
	}
}

replay_destroy :: proc(run: ^Replay_Run) {
	replay_close(run)
	wa.noise_clear(&run.receiver)
	delete(run.first)
	delete(run.latest)
	delete(run.failure)
	strings.builder_destroy(&run.trace)
}

// Compare a fresh load of the snapshot file with the model: outbox contents,
// retained content, the stable caller intent and both ratchets.
replay_check_durable :: proc(run: ^Replay_Run, step: string) -> bool {
	store: wa.State_Store
	defer wa.state_store_clear(&store)

	loaded := wa.state_store_load(&store, run.f.path, fixture_identity())
	if !replay_expect(run, loaded.kind == .None, "%s: snapshot does not load: %v", step, loaded.kind) {
		return false
	}

	address, addressed := wa.socket_signal_address(&run.peer.socket, SOCKET_B)
	assert(addressed.kind == .None)
	defer delete(address)

	canonical, canonical_error := wa.socket_signal_address(&run.peer.socket, SOCKET_A)
	assert(canonical_error.kind == .None)
	defer delete(canonical)

	key_name := fmt.aprintf("%s|%s", SOCKET_GROUP, canonical)
	defer delete(key_name)

	pending, pending_found := wa.state_store_get(&store, .Outbound_Message, SOCKET_ID)
	_, retained := wa.state_store_get(&store, .Outbound_Content, SOCKET_ID)
	_, intent := wa.state_store_get(&store, .Captured_Message, SOCKET_ID)
	replay_expect(run, intent, "%s: the caller's intent record is gone", step)
	replay_expect(
		run,
		pending_found == run.model.pending,
		"%s: durable outbox pending=%v, model expects %v",
		step,
		pending_found,
		run.model.pending,
	)
	replay_expect(
		run,
		retained == run.model.committed,
		"%s: durable content retained=%v, model expects %v",
		step,
		retained,
		run.model.committed,
	)

	if pending_found && run.model.pending {
		replay_expect(
			run,
			bytes.equal(pending, run.first),
			"%s: the durable outbox differs from the first committed stanza",
			step,
		)
	}

	session := new(wa.Signal_Session)
	defer {
		wa.signal_session_clear(session)
		free(session)
	}

	data, found := wa.state_store_get(&store, .Session, address)
	assert(found && wa.signal_session_decode(session, data).kind == .None)
	sent := i64(1) if run.model.committed else i64(0)
	replay_expect(
		run,
		session.send_counter == sent,
		"%s: durable pairwise send counter %d, model expects %d",
		step,
		session.send_counter,
		sent,
	)
	snapshot, group_found := wa.state_store_get(&store, .Sender_Key, key_name)
	replay_expect(
		run,
		group_found == run.model.committed,
		"%s: durable sender key present=%v, model expects %v",
		step,
		group_found,
		run.model.committed,
	)

	if group_found {
		record := new(wa.Signal_Group_Record)
		defer {
			wa.signal_group_record_clear(record)
			free(record)
		}

		decoded := wa.signal_group_record_decode(record, snapshot)
		replay_expect(
			run,
			decoded == .None && record.count == 1 && record.states[0].next_iteration == 1,
			"%s: durable sender key did not advance exactly once",
			step,
		)
	}

	replay_expect(
		run,
		run.acks_observed == run.model.acks && run.escaped == run.model.escaped,
		"%s: observed %d ACKs and %d stanzas at the peer, model expects %d and %d",
		step,
		run.acks_observed,
		run.escaped,
		run.model.acks,
		run.model.escaped,
	)

	return run.failure == ""
}

// Submit the same logical message. The first accepted call encrypts and
// commits; every later call must resend the committed stanza unchanged.
replay_submit :: proc(run: ^Replay_Run, write: Replay_Write, storage_fails := false) -> bool {
	socket := &run.peer.socket
	body := socket_body()
	defer delete(body)

	canonical, addressed := wa.socket_signal_address(socket, SOCKET_A)
	assert(addressed.kind == .None)
	defer delete(canonical)

	missing := fmt.aprintf("%s/absent/state.bin", run.directory)
	defer delete(missing)

	duplicate := run.model.pending
	revision := run.f.store.revision
	run.write = write

	if storage_fails {
		socket.config.state_path = missing
	}

	id: string
	err: wa.Socket_Error

	if duplicate {
		id, err = wa.socket_send_group(socket, SOCKET_GROUP, body, message_id = SOCKET_ID)
	} else {
		id, err = wa.socket_group_send_prepared(
			socket,
			SOCKET_GROUP,
			"pn",
			"",
			SOCKET_ID,
			"",
			canonical,
			body,
			[]string{SOCKET_B},
		)
	}
	defer delete(id)

	socket.config.state_path = run.f.path
	step := "duplicate submission" if duplicate else "submission"

	if storage_fails {
		run.storage_faults += 1
		// A failed commit ends the connection. Nothing was sent and nothing changed on disk.
		run.model.online = false
		replay_note(run, .Storage_Failure, "submit: snapshot write fails -> nothing sent or saved, connection lost")
		replay_expect(run, err.kind == .State_Failed, "storage failure returned %v", err.kind)
		replay_expect(run, socket.phase == .Failed, "storage failure left the socket %v", socket.phase)

		return replay_check_durable(run, "after storage failure")
	}

	if !duplicate {
		run.model.committed, run.model.pending = true, true
		pending, found := wa.state_store_get(&run.f.store, .Outbound_Message, SOCKET_ID)

		if !replay_expect(run, found, "the first submission left no pending stanza") {
			return false
		}

		run.first = bytes.clone(pending)
		replay_note(run, .First_Commit, "submit: encrypted and committed")
	} else {
		replay_note(run, .Duplicate_Submission, "submit again: committed stanza reused")
		replay_expect(
			run,
			run.f.store.revision == revision,
			"a duplicate submission changed the store revision",
		)
	}

	switch write {
	case .Delivered:
		run.model.escaped += 1
		run.model.delivered_here = true
		strings.write_string(&run.trace, "  write: delivered\n")
		replay_expect(run, err.kind == .None && id == SOCKET_ID, "%s returned %v", step, err.kind)
		replay_expect(run, socket.phase == .Online, "%s left the socket %v", step, socket.phase)
	case .Lost_Before_Wire:
		run.model.online = false
		replay_note(run, .Write_Lost_Before_Wire, "  write: failed before any byte left -> connection lost")
		replay_expect(run, err.kind == .Session_Failed, "%s with a failed write returned %v", step, err.kind)
		replay_expect(run, socket.phase == .Failed, "a failed write left the socket %v", socket.phase)
	case .Lost_After_Wire:
		run.model.escaped += 1
		run.model.online = false
		replay_note(run, .Write_Lost_After_Wire, "  write: stanza left, then failed -> connection lost")
		replay_expect(run, err.kind == .Session_Failed, "%s with a failed write returned %v", step, err.kind)
		replay_expect(run, socket.phase == .Failed, "a failed write left the socket %v", socket.phase)
	}

	if write != .Lost_Before_Wire && run.escaped == run.model.escaped {
		// A retry carries the ciphertext of the first commit, never a new one.
		replay_expect(
			run,
			bytes.equal(run.latest, run.first),
			"%s sent a stanza that differs from the first committed one",
			step,
		)
	}

	return replay_check_durable(run, step)
}

replay_ack :: proc(run: ^Replay_Run) -> bool {
	peer := run.peer
	peer.input_size = socket_recovery_ack_frame(peer.input[:])
	peer.input_at = 0
	event, err := wa.socket_read(&peer.socket)
	replay_expect(
		run,
		err.kind == .None && event.kind == .None && peer.socket.phase == .Online,
		"reading the ACK returned %v with the socket %v",
		err.kind,
		peer.socket.phase,
	)

	if peer.input_at == peer.input_size && peer.socket.client.noise.read_counter == 1 {
		run.acks_observed += 1
	}

	run.model.pending, run.model.acked = false, true
	run.model.acks += 1
	replay_note(run, .Ack, "ack: outbox entry removed")

	return replay_check_durable(run, "after ACK")
}

replay_reopen :: proc(run: ^Replay_Run) -> bool {
	event := Replay_Event.Reopen_Before_Commit
	state := "nothing committed"

	if run.model.pending {
		event, state = .Reopen_With_Pending, "stanza pending"
	} else if run.model.acked {
		event, state = .Reopen_After_Ack, "acknowledged"
	}

	replay_close(run)
	replay_open(run, false)
	replay_note(run, event, "reopen from disk: %s", state)

	return replay_check_durable(run, "after reopen")
}

// Choose one legal step. A lost connection can only be reopened, and an
// acknowledged message is never submitted again.
replay_random_step :: proc(run: ^Replay_Run) -> bool {
	model := &run.model

	if !model.online {
		return replay_reopen(run)
	}

	choice := replay_next(run, 8)

	if !model.committed {
		switch choice {
		case 0, 1:
			if run.storage_faults < 2 {
				return replay_submit(run, .Delivered, storage_fails = true)
			}

			return replay_reopen(run)
		case 2:
			return replay_reopen(run)
		case 3:
			return replay_submit(run, .Lost_Before_Wire)
		case 4:
			return replay_submit(run, .Lost_After_Wire)
		case:
			return replay_submit(run, .Delivered)
		}
	}

	assert(model.pending)

	switch choice {
	case 0:
		return replay_submit(run, .Lost_Before_Wire)
	case 1:
		return replay_submit(run, .Lost_After_Wire)
	case 2, 3:
		return replay_submit(run, .Delivered)
	case 4, 5:
		return replay_reopen(run)
	case:
		if model.delivered_here {
			return replay_ack(run)
		}

		return replay_submit(run, .Delivered)
	}
}

// After the random prefix every schedule must still reach an acknowledged
// message within a fixed number of ordinary steps.
replay_finish :: proc(run: ^Replay_Run) -> bool {
	strings.write_string(&run.trace, "recover:\n")

	for _ in 0 ..< REPLAY_FINISH_STEPS {
		model := &run.model
		ok := true

		if model.acked {
			break
		} else if !model.online {
			ok = replay_reopen(run)
		} else if !model.delivered_here {
			ok = replay_submit(run, .Delivered)
		} else {
			ok = replay_ack(run)
		}

		if !ok {
			return false
		}
	}

	if !replay_expect(run, run.model.acked, "recovery did not reach an acknowledged message") {
		return false
	}

	if !replay_reopen(run) {
		return false
	}

	// The real receiver session decrypts the one ciphertext every attempt carried.
	receiver, found := wa.state_store_get(&run.f.store, .Captured_Message, "socket-peer-session")
	assert(found && wa.signal_session_decode(&run.f.pair.a, receiver).kind == .None)
	socket_peer_decrypt(run.f, run.first)
	strings.write_string(&run.trace, "peer: decrypted the committed stanza once\n")

	return true
}

// Run one seed in an owned directory. The caller reads the trace, the
// witnessed events and any failure, then destroys the run.
replay_run :: proc(run: ^Replay_Run, seed: u64, directory: string) {
	run^ = {
		seed      = seed,
		random    = seed,
		directory = directory,
	}

	strings.builder_init(&run.trace)
	previous := context.user_ptr
	context.user_ptr = run
	defer context.user_ptr = previous

	replay_open(run, true)

	if !replay_check_durable(run, "before any submission") {
		return
	}

	for _ in 0 ..< REPLAY_RANDOM_STEPS {
		if run.model.acked {
			break
		}

		if !replay_random_step(run) {
			return
		}
	}

	replay_finish(run)
}
