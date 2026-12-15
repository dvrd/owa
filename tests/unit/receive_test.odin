package whatsapp_test

import wire_frames "../fixtures/message_transport"
import "core:bytes"
import "core:crypto"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:time"
import test_fixtures "../fixtures/client"
import "shared:surf"
import wa "shared:whatsapp"

@(test)
mandatory_control_ack_malformed_envelopes_do_not_send_or_commit :: proc(t: ^testing.T) {
	for tag in ([]string{"receipt", "call"}) {
		for attrs in ([]([]wa.Binary_Node_Attribute) {
				{{"from", "222@s.whatsapp.net"}},
				{{"id", "synthetic-routing-id"}},
				{{"id", ""}, {"from", "222@s.whatsapp.net"}},
				{{"id", "synthetic-routing-id"}, {"from", ""}},
			}) {
			f := test_fixtures.negative_ack_fixture()
			defer test_fixtures.negative_ack_destroy(f)

			wire: test_fixtures.Send_Id_Wire
			test_fixtures.send_id_wire_connect(&f.socket, &wire)
			defer wa.socket_close(&f.socket)

			before := test_fixtures.negative_ack_disk(f)
			defer delete(before)

			revision, durable := f.store.revision, f.store.durable_revision
			event, error := wa.socket_process_node(&f.socket, test_fixtures.ack_routing_node(tag, "", attrs))
			testing.expect_value(t, error.kind, .Protocol_Error)
			testing.expect_value(t, event.kind, .None)
			testing.expect_value(t, wire.used, 0)
			testing.expect_value(t, f.socket.client.noise.write_counter, u64(0))
			test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)
		}
	}
}

@(test)
mandatory_control_ack_write_failure_is_terminal_without_chat_commit :: proc(t: ^testing.T) {
	for tag in ([]string{"receipt", "call"}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		defer wa.socket_close(&f.socket)

		f.socket.websocket.write = wire_frames.writer(status_ack_failed_write)
		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		event, error := wa.socket_process_node(
			&f.socket,
			test_fixtures.ack_routing_node(tag, "", {{"id", "synthetic-routing-id"}, {"from", "222@s.whatsapp.net"}}),
		)
		testing.expect_value(t, error.kind, .Session_Failed)
		testing.expect_value(t, error.session.kind, .Client_Failed)
		testing.expect_value(t, event.kind, .None)
		testing.expect_value(t, f.socket.phase, .Failed)
		testing.expect_value(t, wire.used, 0)
		test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)
	}
}

// Synthetic keys and a real established Signal exchange. Adapted from the
// owned encrypted_recovery fixture; no account material or fabricated sessions.
inbound_alias_private :: proc(start: int) -> [32]u8 {
	value: [32]u8

	for &b, i in value {
		b = u8(start + i)
	}

	value[0] &= 248
	value[31] = value[31] & 127 | 64

	return value
}

inbound_alias_local :: proc(start: int, registration: u32) -> wa.Signal_Recipient_Keys {
	return {
		identity_private = inbound_alias_private(start),
		registration_id = registration,
		signed_prekey_private = inbound_alias_private(start + 32),
		signed_prekey_id = 7,
		has_prekey = true,
		prekey_private = inbound_alias_private(start + 64),
		prekey_id = 9,
	}
}

inbound_alias_fixture :: proc(existing_lid: bool, first: []u8 = nil, second: []u8 = nil, next_wire: ^[]u8 = nil) -> (^test_fixtures.Negative_Ack_Fixture, []u8) {
	f := test_fixtures.negative_ack_fixture()
	a, b := inbound_alias_local(0, 100), inbound_alias_local(96, 200)
	public_a, public_b := wa.signal_curve_public(a.identity_private), wa.signal_curve_public(b.identity_private)
	bundle := wa.Signal_Prekey_Bundle {
		registration_id      = b.registration_id,
		identity_public      = public_b,
		signed_prekey_id     = b.signed_prekey_id,
		signed_prekey_public = wa.signal_curve_public(b.signed_prekey_private),
		has_prekey           = true,
		prekey_id            = b.prekey_id,
		prekey_public        = wa.signal_curve_public(b.prekey_private),
	}

	signed: [33]u8
	signed[0] = 5
	copy(signed[1:], bundle.signed_prekey_public[:])
	bundle.signed_prekey_signature, _ = wa.signal_curve_sign(b.identity_private, signed[:])
	sender, receiver: wa.Signal_Session
	defer {
		wa.signal_session_clear(&sender)
		wa.signal_session_clear(&receiver)
	}

	assert(
		wa.signal_session_init_initiator(&sender, a.identity_private, a.registration_id, bundle, public_b).kind == .None,
	)
	wire, plaintext: [4096]u8
	kind, size, error := wa.signal_session_encrypt(&sender, wire[:], []u8{1}, public_b)
	assert(error.kind == .None && kind == .Prekey)
	_, consumed, prekey_error := wa.signal_session_decrypt_prekey(&receiver, plaintext[:], wire[:size], b, public_a)
	assert(prekey_error.kind == .None && consumed == 9)
	kind, size, error = wa.signal_session_encrypt(&receiver, wire[:], []u8{1}, public_a)
	assert(error.kind == .None && kind == .Whisper)
	_, error = wa.signal_session_decrypt(&sender, plaintext[:], wire[:size], public_b)
	assert(error.kind == .None && !sender.pending_prekey)
	length := copy(plaintext[:], first)
	if first == nil {
		message_error: wa.Message_Error
		length, message_error = wa.text_message_encode(plaintext[:], {kind = .Conversation, text = "synthetic inbound alias"})

		assert(message_error == .None)
	}

	plaintext[length] = 1
	kind, size, error = wa.signal_session_encrypt(&sender, wire[:], plaintext[:length + 1], public_b)
	assert(error.kind == .None && kind == .Whisper)
	encrypted := make([]u8, size)
	copy(encrypted, wire[:size])
	if next_wire != nil {
		length = copy(plaintext[:], second)
		plaintext[length] = 1
		kind, size, error = wa.signal_session_encrypt(&sender, wire[:], plaintext[:length+1], public_b)
		assert(error.kind == .None && kind == .Whisper)
		next_wire^ = bytes.clone(wire[:size])
	}

	count, encoded := wa.signal_session_encode(nil, &receiver)
	assert(encoded.kind == .Destination_Undersized)
	data := make([]u8, count)
	defer {
		crypto.zero_explicit(raw_data(data), len(data))
		delete(data)
	}

	_, encoded = wa.signal_session_encode(data, &receiver)
	assert(encoded.kind == .None)
	address := existing_lid ? "999:1@lid" : "111:1@s.whatsapp.net"
	assert(wa.state_store_set(&f.store, .Session, address, data).kind == .None)
	assert(wa.state_store_set(&f.store, .Identity, address, public_a[:]).kind == .None)
	f.auth.credentials.identity_private = b.identity_private
	f.auth.credentials.registration_id = b.registration_id
	f.auth.account.jid_size = copy(f.auth.account.jid[:], "222:1@s.whatsapp.net")
	assert(wa.state_store_save(&f.store, f.path).kind == .None)

	return f, encrypted
}

inbound_alias_node :: proc(encrypted: []u8, lid_primary, group: bool) -> wa.Binary_Node {
	primary := lid_primary ? "999:1@lid" : "111:1@s.whatsapp.net"
	attrs := make([dynamic]wa.Binary_Node_Attribute)
	append(&attrs, {"id", "owa427-inbound"}, {"type", "text"})

	if group {
		append(&attrs, {"from", "123@g.us"}, {"participant", primary})
	} else {
		append(&attrs, {"from", primary})
	}

	field := group ? (lid_primary ? "participant_pn" : "participant_lid") : (lid_primary ? "sender_pn" : "sender_lid")
	append(&attrs, {field, lid_primary ? "111@s.whatsapp.net" : "999@lid"})

	children := make([]wa.Binary_Node, 1)
	children[0] = {
		tag     = "enc",
		attrs   = make([]wa.Binary_Node_Attribute, 1),
		content = encrypted,
	}

	children[0].attrs[0] = {"type", "msg"}

	return {tag = "message", attrs = attrs[:], content = children}
}

inbound_alias_node_destroy :: proc(node: wa.Binary_Node) {
	delete(node.attrs)
	children := node.content.([]wa.Binary_Node)

	for child in children {
		delete(child.attrs)
	}

	delete(children)
}

inbound_alias_process :: proc(f: ^test_fixtures.Negative_Ack_Fixture, node: wa.Binary_Node) -> (wa.Socket_Event, wa.Socket_Error) {
	history: bool

	return wa.socket_process_message(&f.socket, node, &history)
}

@(test)
inbound_alias_established_session_is_discovered_before_decrypt_and_dedup :: proc(t: ^testing.T) {
	for lid_primary in ([]bool{true, false}) {
		for group in ([]bool{false, true}) {
			f, encrypted := inbound_alias_fixture(!lid_primary)
			defer test_fixtures.negative_ack_destroy(f)

			defer delete(encrypted)

			node := inbound_alias_node(encrypted, lid_primary, group)
			defer inbound_alias_node_destroy(node)

			event, error := inbound_alias_process(f, node)
			testing.expect_value(t, error.kind, .None)
			testing.expect_value(t, event.kind, .Message)

			if event.message == nil {
				continue
			}
			defer wa.socket_message_destroy(event.message)

			alias, have := wa.state_store_get(&f.store, .LID_Mapping, "lid:999@lid")
			testing.expect(t, have && string(alias) == "111@s.whatsapp.net")
			key := group ? "123@g.us|111:1@s.whatsapp.net|owa427-inbound" : "|111:1@s.whatsapp.net|owa427-inbound"
			_, inbox := wa.state_store_get(&f.store, .Inbox_Message, key)
			testing.expect(t, inbox)
			testing.expect_value(t, wa.socket_message_complete(&f.socket, event.message).kind, .None)
			// Reopen durable store, then replay through the OTHER primary address.
			restored: wa.State_Store
			assert(wa.state_store_load(&restored, f.path, f.store.identity).kind == .None)
			wa.state_store_clear(&f.store)
			f.store = restored
			before := test_fixtures.negative_ack_disk(f)
			defer delete(before)

			revision, durable := f.store.revision, f.store.durable_revision
			other := inbound_alias_node(encrypted, !lid_primary, group)
			defer inbound_alias_node_destroy(other)

			duplicate, duplicate_error := inbound_alias_process(f, other)
			testing.expect_value(t, duplicate_error.kind, .None)
			testing.expect_value(t, duplicate.kind, .None)
			test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
		}
	}
}

@(test)
inbound_alias_failed_decrypt_or_save_never_commits_hints :: proc(t: ^testing.T) {
	for fail_save in ([]bool{false, true}) {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		bad_path: string
		defer delete(bad_path)

		if fail_save {
			bad_path = fmt.aprintf("%s/missing/state", f.directory)
			f.socket.config.state_path = bad_path
		} else {
			encrypted[len(encrypted) - 1] ~= 1
		}

		node := inbound_alias_node(encrypted, true, false)
		defer inbound_alias_node_destroy(node)

		event, error := inbound_alias_process(f, node)
		testing.expect(t, error.kind != .None)
		testing.expect_value(t, event.kind, .None)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

inbound_alias_extra_attr :: proc(node: ^wa.Binary_Node, attr: wa.Binary_Node_Attribute) {
	attrs := make([]wa.Binary_Node_Attribute, len(node.attrs) + 1)
	copy(attrs, node.attrs)
	attrs[len(node.attrs)] = attr
	delete(node.attrs)
	node.attrs = attrs
}

@(test)
inbound_alias_refuses_conflicting_invalid_and_ambiguous_sender_hints :: proc(t: ^testing.T) {
	for added in ([]wa.Binary_Node_Attribute {
			{"addressing_mode", "pn"},
			{"addressing_mode", "unknown"},
			{"sender_pn", "333@s.whatsapp.net"},
			{"sender_lid", "999@lid"},
			{"sender_pn", "111@s.whatsapp.net"},
			{"sender_pn", "111:2@s.whatsapp.net"},
			{"sender_pn", "111@lid"},
			{"sender_pn", "invalid"},
			{"sender_pn", ""},
		}) {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		node := inbound_alias_node(encrypted, true, false)
		defer inbound_alias_node_destroy(node)

		// sender_pn is already present. To exercise both conflicts and bad values,
		// change that field when the added key repeats it; duplicate is separate.
		if added.key == "sender_pn" && added.value != "333@s.whatsapp.net" && added.value != "111@s.whatsapp.net" {
			node.attrs[len(node.attrs) - 1] = added
		} else {
			inbound_alias_extra_attr(&node, added)
		}

		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		event, error := inbound_alias_process(f, node)
		testing.expect(t, error.kind != .None)
		testing.expect_value(t, event.kind, .None)
		if event.message != nil {
			wa.socket_message_destroy(event.message)
		}

		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

@(test)
inbound_alias_refuses_existing_mapping_or_identity_pin_conflicts :: proc(t: ^testing.T) {
	for mapping_conflict in ([]bool{false, true}) {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		if mapping_conflict {
			assert(wa.socket_lid_mapping_stage(&f.store, "111@s.whatsapp.net", "888@lid").kind == .None)
		} else {
			identity := wa.signal_curve_public(inbound_alias_private(32))
			assert(wa.state_store_set(&f.store, .Identity, "999:1@lid", identity[:]).kind == .None)
		}

		assert(wa.state_store_save(&f.store, f.path).kind == .None)
		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		node := inbound_alias_node(encrypted, true, true)
		defer inbound_alias_node_destroy(node)

		event, error := inbound_alias_process(f, node)
		testing.expect_value(t, error.kind, .Identity_Changed)
		testing.expect_value(t, event.kind, .None)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

@(test)
inbound_alias_preserves_no_hint_and_accepts_same_device_and_canonical_domains :: proc(t: ^testing.T) {
	for variant in 0 ..< 4 {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		node := inbound_alias_node(encrypted, variant != 0, false)
		defer inbound_alias_node_destroy(node)

		if variant == 0 {
			node.attrs = node.attrs[:len(node.attrs) - 1]
		}

		if variant == 1 {
			node.attrs[len(node.attrs) - 1].value = "111:1@s.whatsapp.net"
		}

		if variant == 2 {
			node.attrs[len(node.attrs) - 1].value = "111@c.us"
		}

		if variant == 3 {
			inbound_alias_extra_attr(&node, {"addressing_mode", "lid"})

			inbound_alias_extra_attr(&node, {"participant_pn", "111:1@c.us"})
		}

		event, error := inbound_alias_process(f, node)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, event.kind, .Message)

		if event.message != nil {
			wa.socket_message_destroy(event.message)
		}

		_, mapped := wa.state_store_get(&f.store, .LID_Mapping, "lid:999@lid")
		testing.expect_value(t, mapped, variant != 0)
	}
}

@(test)
inbound_alias_unsupported_encryption_preflight_precedes_hint_processing :: proc(t: ^testing.T) {
	f, encrypted := inbound_alias_fixture(false)
	defer test_fixtures.negative_ack_destroy(f)

	defer delete(encrypted)

	node := inbound_alias_node(encrypted, true, true)
	defer inbound_alias_node_destroy(node)

	node.content.([]wa.Binary_Node)[0].attrs[0].value = "msmsg"
	inbound_alias_extra_attr(&node, {"addressing_mode", "invalid"})

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	event, error := inbound_alias_process(f, node)
	testing.expect_value(t, error.kind, .Unsupported_Message_Encryption)
	testing.expect_value(t, event.kind, .None)
	test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
}

@(test)
inbound_alias_skipped_self_echo_and_unencrypted_control_cannot_install_hints :: proc(t: ^testing.T) {
	for own_group in ([]bool{false, true}) {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		node := inbound_alias_node(encrypted, !own_group, own_group)
		defer inbound_alias_node_destroy(node)

		if own_group {
			f.auth.account.jid_size = copy(f.auth.account.jid[:], "111:1@s.whatsapp.net")
		} else {
			node.content.([]wa.Binary_Node)[0].tag = "unavailable"
		}

		event, error := inbound_alias_process(f, node)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, event.kind, .None)
		_, have := wa.state_store_get(&f.store, .LID_Mapping, "lid:999@lid")
		testing.expect(t, !have)
	}
}

@(test)
inbound_alias_inbox_key_preserves_uninitialized_state_rejection :: proc(t: ^testing.T) {
	store: wa.State_Store
	socket := wa.Socket {
		store = &store,
	}

	key, error := wa.socket_inbox_key(&socket, "", "111@s.whatsapp.net", "inbox-guard")
	defer delete(key)

	testing.expect_value(t, error.kind, .Invalid_State)
	testing.expect_value(t, key, "")
}

@(test)
inbound_alias_inbox_key_preserves_nil_socket_and_store_rejection :: proc(t: ^testing.T) {
	for socket in ([](^wa.Socket){nil, new(wa.Socket)}) {
		defer if socket != nil {
			free(socket)
		}

		key, error := wa.socket_inbox_key(socket, "", "111@s.whatsapp.net", "inbox-guard")
		defer delete(key)

		testing.expect_value(t, error.kind, .Invalid_State)
		testing.expect_value(t, key, "")
	}

	key, error := wa.socket_inbox_key_store(nil, "", "111@s.whatsapp.net", "inbox-guard")
	defer delete(key)

	testing.expect_value(t, error.kind, .Invalid_State)
	testing.expect_value(t, key, "")
}

@(test)
inbound_alias_own_device_classification_requires_successful_decrypt_and_staged_mapping :: proc(t: ^testing.T) {
	for group in ([]bool{false, true}) {
		for corrupt in ([]bool{false, true}) {
			f, encrypted := inbound_alias_fixture(false)
			defer test_fixtures.negative_ack_destroy(f)

			defer delete(encrypted)

			f.auth.account.jid_size = copy(f.auth.account.jid[:], "111:2@s.whatsapp.net")
			node := inbound_alias_node(encrypted, true, group)
			defer inbound_alias_node_destroy(node)

			before := test_fixtures.negative_ack_disk(f)
			defer delete(before)

			revision, durable := f.store.revision, f.store.durable_revision

			if corrupt {
				encrypted[len(encrypted) - 1] ~= 1
			}

			event, error := inbound_alias_process(f, node)

			if corrupt {
				testing.expect(t, error.kind != .None)
				testing.expect_value(t, event.kind, .None)
				test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
				continue
			}

			testing.expect_value(t, error.kind, .None)
			testing.expect_value(t, event.kind, .Message)

			if event.message == nil {
				continue
			}

			testing.expect(t, event.message.from_me)
			wa.socket_message_destroy(event.message)
			restored: wa.State_Store
			assert(wa.state_store_load(&restored, f.path, f.store.identity).kind == .None)
			wa.state_store_clear(&f.store)
			f.store = restored
			count := 0

			for record in f.store.records {
				if record.kind != .Inbox_Message {
					continue
				}

				recovered, restore_error := wa.socket_inbox_record_restore(&f.socket, record)
				testing.expect_value(t, restore_error.kind, .None)

				if recovered != nil {
					count += 1
					testing.expect(t, recovered.from_me)
					wa.socket_message_destroy(recovered)
				}
			}

			testing.expect_value(t, count, 1)
		}
	}
}

@(test)
inbound_alias_self_classification_refuses_invalid_owner_state :: proc(t: ^testing.T) {
	testing.expect(t, !wa.socket_sender_is_self(nil, "111@s.whatsapp.net"))
	socket: wa.Socket
	testing.expect(t, !wa.socket_sender_is_self(&socket, "111@s.whatsapp.net"))
	store: wa.State_Store
	auth: wa.Auth_State
	testing.expect(t, !wa.socket_sender_is_self_store(nil, &auth, "111@s.whatsapp.net"))
	testing.expect(t, !wa.socket_sender_is_self_store(&store, &auth, "111@s.whatsapp.net"))
	testing.expect(t, !wa.socket_sender_is_self_store(&store, nil, "111@s.whatsapp.net"))
}

// These maps qualify the existing bounded ACK policy, not a server acceptance
// contract. The independent implementations disagree on normal type/local from;
// see docs/message-ack-contract-20261113.md before changing that policy.
Message_Ack_Vector :: struct {
	attrs, expected: []wa.Binary_Node_Attribute,
	unavailable:     bool,
	error_code:      u32,
	local:           string,
}

message_ack_expect :: proc(t: ^testing.T, wire: ^test_fixtures.Send_Id_Wire, expected: []wa.Binary_Node_Attribute) {
	testing.expect(t, wire.used > 0)

	if wire.used == 0 {
		return
	}

	plain: [2048]u8
	encoded := test_fixtures.send_id_wire_plain(wire, plain[:])
	doc, error := wa.binary_node_decode(transmute([]u8)encoded)
	assert(error.kind == .None)
	defer wa.binary_document_destroy(&doc)

	testing.expect_value(t, doc.root.tag, "ack")
	testing.expect_value(t, len(doc.root.attrs), len(expected))

	for attr in expected {
		value, found := wa.node_attr(doc.root, attr.key)
		testing.expect(t, found && value == attr.value)
	}
}

message_ack_vector :: proc(t: ^testing.T, vector: Message_Ack_Vector) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	copy(f.auth.account.jid[:], vector.local)
	f.auth.account.jid_size = len(vector.local)
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.socket_close(&f.socket)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	children := [1]wa.Binary_Node{{tag = "unavailable"}}

	node := wa.Binary_Node {
		tag   = "message",
		attrs = vector.attrs,
	}

	if vector.unavailable {
		node.content = children[:]
	}

	buffer: [2048]u8
	count, encoded := wa.binary_node_encode(buffer[:], node)
	assert(encoded.kind == .None)
	doc, decoded := wa.binary_node_decode(buffer[:count])
	assert(decoded.kind == .None)
	error := wa.socket_acknowledge(&f.socket, doc.root, vector.error_code)
	wa.binary_document_destroy(&doc)

	for &value in buffer {
		value = 0xa5
	}

	testing.expect_value(t, error.kind, .None)
	message_ack_expect(t, &wire, vector.expected)
	testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))
	test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)
}

@(test)
message_ack_normal_policy_uses_exact_encrypted_maps_after_document_release :: proc(t: ^testing.T) {
	for local in ([]string{"", "111:1@s.whatsapp.net"}) {
		for optional in ([]([]wa.Binary_Node_Attribute){{}, {{"type", "text"}}, {{"type", ""}}}) {
			attrs := [3]wa.Binary_Node_Attribute{{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}, {}}

			count := 2

			if len(optional) > 0 {
				attrs[2] = optional[0]
				count = 3
			}

			message_ack_vector(
				t,
				{
					attrs = attrs[:count],
					local = local,
					expected = {{"id", "synthetic-ack-id"}, {"to", "222@s.whatsapp.net"}, {"class", "message"}},
				},
			)
		}
	}
}

@(test)
message_ack_optional_participant_and_recipient_preserve_presence :: proc(t: ^testing.T) {
	for participant in ([]string{"333:4@s.whatsapp.net", ""}) {
		for recipient in ([]string{"444@s.whatsapp.net", ""}) {
			message_ack_vector(
				t,
				{
					attrs = {
						{"id", "synthetic-ack-id"},
						{"from", "222@s.whatsapp.net"},
						{"type", "media"},
						{"participant", participant},
						{"recipient", recipient},
					},
					expected = {
						{"id", "synthetic-ack-id"},
						{"to", "222@s.whatsapp.net"},
						{"class", "message"},
						{"participant", participant},
						{"recipient", recipient},
					},
				},
			)
		}
	}
}

@(test)
message_ack_unavailable_and_error_maps_remain_separate_legacy_policies :: proc(t: ^testing.T) {
	for kind in ([]string{"text", ""}) {
		message_ack_vector(
			t,
			{
				attrs = {{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}, {"type", kind}},
				unavailable = true,
				local = "111:1@s.whatsapp.net",
				expected = {
					{"id", "synthetic-ack-id"},
					{"to", "222@s.whatsapp.net"},
					{"class", "message"},
					{"type", kind},
					{"from", "111:1@s.whatsapp.net"},
				},
			},
		)
		message_ack_vector(
			t,
			{
				attrs = {{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}, {"type", kind}},
				error_code = 487,
				local = "111:1@s.whatsapp.net",
				expected = {
					{"id", "synthetic-ack-id"},
					{"to", "222@s.whatsapp.net"},
					{"class", "message"},
					{"type", kind},
					{"error", "487"},
				},
			},
		)
	}

	// No local identity is an artificial private-helper state, not paired support.
	message_ack_vector(
		t,
		{
			attrs = {{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}},
			unavailable = true,
			expected = {{"id", "synthetic-ack-id"}, {"to", "222@s.whatsapp.net"}, {"class", "message"}, {"from", ""}},
		},
	)
	message_ack_vector(
		t,
		{
			attrs = {{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}},
			error_code = 487,
			expected = {
				{"id", "synthetic-ack-id"},
				{"to", "222@s.whatsapp.net"},
				{"class", "message"},
				{"error", "487"},
			},
		},
	)
}

@(test)
message_ack_missing_or_empty_mandatory_attrs_do_not_write :: proc(t: ^testing.T) {
	for attrs in ([]([]wa.Binary_Node_Attribute) {
			{{"from", "222@s.whatsapp.net"}},
			{{"id", "synthetic-ack-id"}},
			{{"id", ""}, {"from", "222@s.whatsapp.net"}},
			{{"id", "synthetic-ack-id"}, {"from", ""}},
		}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		defer wa.socket_close(&f.socket)

		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		error := wa.socket_acknowledge(&f.socket, {tag = "message", attrs = attrs})

		testing.expect_value(t, error.kind, .Protocol_Error)
		testing.expect_value(t, wire.used, 0)
		testing.expect_value(t, f.socket.client.noise.write_counter, u64(0))
		test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)
	}
}

@(test)
message_ack_write_failure_does_not_mutate_or_replay_intent :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.socket_close(&f.socket)

	f.socket.websocket.write = wire_frames.writer(status_ack_failed_write)
	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	error := wa.socket_acknowledge(
		&f.socket,
		{tag = "message", attrs = {{"id", "synthetic-ack-id"}, {"from", "222@s.whatsapp.net"}}},
	)
	testing.expect_value(t, error.kind, .Session_Failed)
	testing.expect_value(t, f.socket.phase, .Failed)
	testing.expect_value(t, wire.used, 0)
	test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)
	after := test_fixtures.negative_ack_disk(f)
	defer delete(after)

	testing.expect(t, bytes.equal(before, after))
}

@(test)
negative_ack_error_presence_rejects_tracked_intent_without_any_mutation :: proc(t: ^testing.T) {
	// Error presence, not successful numeric parsing, determines rejection.
	for value in ([]string{"479", "463", "", "not-a-number", "0", "-1"}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		event, error := wa.socket_process_node(
			&f.socket,
			{tag = "ack", attrs = {{"class", "message"}, {"id", "owned-id"}, {"error", value}}},
		)
		testing.expect_value(t, event.kind, .None)
		testing.expect_value(t, error.kind, .Message_Rejected)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
		wire, pending := wa.state_store_get(&f.store, .Outbound_Message, "owned-id")
		testing.expect(t, pending && bytes.equal(wire, transmute([]u8)string("synthetic wire")))
		_, retained := wa.state_store_get(&f.store, .Outbound_Content, "owned-id")
		testing.expect(t, retained)
	}
}

@(test)
negative_ack_retained_or_pending_intent_alone_is_tracked :: proc(t: ^testing.T) {
	for removed in ([]wa.State_Record_Kind{.Outbound_Message, .Outbound_Content}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		assert(wa.state_store_delete(&f.store, removed, "owned-id").kind == .None)
		assert(wa.state_store_save(&f.store, f.path).kind == .None)
		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		_, error := wa.socket_process_node(
			&f.socket,
			{tag = "ack", attrs = {{"class", "message"}, {"id", "owned-id"}, {"error", "479"}}},
		)
		testing.expect_value(t, error.kind, .Message_Rejected)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

@(test)
negative_ack_unknown_missing_id_or_other_class_does_not_abort_session :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision

	for attributes in ([]([]wa.Binary_Node_Attribute) {
			{{"class", "message"}, {"id", "unknown-id"}, {"error", "479"}},
			{{"class", "message"}, {"id", ""}, {"error", ""}},
			{{"class", "message"}, {"error", "malformed"}},
			{{"class", "receipt"}, {"id", "owned-id"}, {"error", "479"}},
			{{"id", "owned-id"}, {"error", "479"}},
		}) {
		event, error := wa.socket_process_node(&f.socket, {tag = "ack", attrs = attributes})

		testing.expect_value(t, event.kind, .None)
		testing.expect_value(t, error.kind, .None)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

@(test)
negative_ack_positive_control_commits_pending_removal_and_retains_content :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	revision := f.store.revision
	_, error := wa.socket_process_node(&f.socket, {tag = "ack", attrs = {{"class", "message"}, {"id", "owned-id"}}})

	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, f.socket.phase, .Online)
	testing.expect_value(t, f.store.revision, revision + 1)
	testing.expect_value(t, f.store.durable_revision, f.store.revision)
	_, pending := wa.state_store_get(&f.store, .Outbound_Message, "owned-id")
	_, retained := wa.state_store_get(&f.store, .Outbound_Content, "owned-id")
	testing.expect(t, !pending && retained)
	restored: wa.State_Store
	defer wa.state_store_clear(&restored)

	testing.expect_value(t, wa.state_store_load(&restored, f.path, f.store.identity).kind, .None)
	_, durable_pending := wa.state_store_get(&restored, .Outbound_Message, "owned-id")
	_, durable_content := wa.state_store_get(&restored, .Outbound_Content, "owned-id")
	testing.expect(t, !durable_pending && durable_content)
	testing.expect_value(t, restored.revision, revision + 1)
}

@(test)
trust_identity_pins_new_key_and_drops_sessions_and_sender_keys_of_that_device :: proc(t: ^testing.T) {
	fixture := identity_api_fixture()
	defer identity_api_fixture_destroy(fixture)

	original := identity_api_pin(1)
	replacement := identity_api_pin(40)
	device := "555:1@s.whatsapp.net"
	testing.expect_value(t, wa.state_store_set(&fixture.store, .Identity, device, original[:]).kind, wa.State_Error_Kind.None)
	doomed := [?]struct {
		kind: wa.State_Record_Kind,
		name: string,
	} {
		{.Session, "555:1@s.whatsapp.net"},
		{.Session, "555:1@s.whatsapp.net#prior-base"},
		{.Sender_Key, "123@g.us|555:1@s.whatsapp.net"},
		{.Sender_Key_Membership, "123@g.us|555:1@s.whatsapp.net"},
	}

	survivors := [?]struct {
		kind: wa.State_Record_Kind,
		name: string,
	}{{.Session, "999:1@s.whatsapp.net"}, {.Sender_Key, "123@g.us|999:1@s.whatsapp.net"}, {.Session, "555:2@s.whatsapp.net"}}

	for record in doomed {
		testing.expect_value(t, wa.state_store_set(&fixture.store, record.kind, record.name, []u8{1}).kind, wa.State_Error_Kind.None)
	}

	for record in survivors {
		testing.expect_value(t, wa.state_store_set(&fixture.store, record.kind, record.name, []u8{1}).kind, wa.State_Error_Kind.None)
	}

	testing.expect_value(t, wa.socket_trust_identity(&fixture.socket, device, replacement).kind, wa.Socket_Error_Kind.None)

	pin, found := wa.state_store_get(&fixture.store, .Identity, device)
	testing.expect(t, found)
	testing.expect(t, bytes.equal(pin, replacement[:]))

	for record in doomed {
		testing.expectf(t, !identity_api_has(&fixture.store, record.kind, record.name), "%v %s survived", record.kind, record.name)
	}

	for record in survivors {
		testing.expectf(t, identity_api_has(&fixture.store, record.kind, record.name), "%v %s lost", record.kind, record.name)
	}

	testing.expect_value(t, fixture.store.revision, fixture.store.durable_revision)
}

@(test)
trust_identity_rejects_invalid_input_and_failed_save_keeps_pin_and_sessions :: proc(t: ^testing.T) {
	fixture := identity_api_fixture()
	defer identity_api_fixture_destroy(fixture)

	original := identity_api_pin(1)
	replacement := identity_api_pin(40)
	device := "555:1@s.whatsapp.net"
	testing.expect_value(t, wa.state_store_set(&fixture.store, .Identity, device, original[:]).kind, wa.State_Error_Kind.None)
	testing.expect_value(t, wa.state_store_set(&fixture.store, .Session, device, []u8{1}).kind, wa.State_Error_Kind.None)
	revision := fixture.store.revision

	zero: [32]u8
	testing.expect_value(t, wa.socket_trust_identity(&fixture.socket, device, zero).kind, wa.Socket_Error_Kind.Invalid_Config)
	testing.expect_value(t, wa.socket_trust_identity(&fixture.socket, "not-a-jid", replacement).kind, wa.Socket_Error_Kind.Invalid_Config)
	testing.expect_value(t, wa.socket_trust_identity(&fixture.socket, "555@g.us", replacement).kind, wa.Socket_Error_Kind.Invalid_Config)
	testing.expect_value(t, wa.socket_trust_identity(nil, device, replacement).kind, wa.Socket_Error_Kind.Invalid_Config)

	fixture.socket.config.state_path = "/nonexistent-whatsapp-library-directory/state"
	testing.expect_value(t, wa.socket_trust_identity(&fixture.socket, device, replacement).kind, wa.Socket_Error_Kind.State_Failed)

	pin, found := wa.state_store_get(&fixture.store, .Identity, device)
	testing.expect(t, found)
	testing.expect(t, bytes.equal(pin, original[:]))
	testing.expect(t, identity_api_has(&fixture.store, .Session, device))
	testing.expect_value(t, fixture.store.revision, revision)
}

// Top-level status is a transport control, distinct from message/status@broadcast.
// Capture the actual masked-WebSocket/Noise output; a viewed receipt or chat event
// must never be emitted. All addresses/content below are synthetic.
@(test)
status_ack_top_level_live_and_offline_preserves_transport_attributes :: proc(t: ^testing.T) {
	for phase in ([]wa.Socket_Phase{.Online, .Provisioning}) {
		for kind in ([]string{"media", "text"}) {
			for offline in ([]string{"true", "false"}) {
				f := test_fixtures.negative_ack_fixture()
				defer test_fixtures.negative_ack_destroy(f)

				before := test_fixtures.negative_ack_disk(f)
				defer delete(before)

				revision, durable := f.store.revision, f.store.durable_revision
				wire: test_fixtures.Send_Id_Wire
				test_fixtures.send_id_wire_connect(&f.socket, &wire)
				defer wa.frame_transport_clear(&f.socket.client.frames)

				f.socket.phase = phase
				event, error := wa.socket_process_node(
					&f.socket,
					{
						tag = "status",
						attrs = {
							{"id", "synthetic-status-id"},
							{"from", "status@broadcast"},
							{"type", kind},
							{"participant", "222@s.whatsapp.net"},
							{"recipient", "333:4@s.whatsapp.net"},
							{"offline", offline},
						},
						content = []u8{1, 2, 3},
					},
				)
				testing.expect_value(t, error.kind, .None)
				testing.expect_value(t, event.kind, .None)
				testing.expect(t, event.message == nil)
				testing.expect(t, wire.used > 0, "status must produce one transport ACK")

				if wire.used == 0 {
					continue
				}

				plain: [2048]u8
				encoded := test_fixtures.send_id_wire_plain(&wire, plain[:])
				document, binary_error := wa.binary_node_decode(transmute([]u8)encoded)
				testing.expect_value(t, binary_error.kind, .None)

				if binary_error.kind != .None {
					continue
				}
				defer wa.binary_document_destroy(&document)

				testing.expect_value(t, document.root.tag, "ack")
				testing.expect_value(t, len(document.root.attrs), 6)

				for expected in ([]wa.Binary_Node_Attribute {
						{"id", "synthetic-status-id"},
						{"to", "status@broadcast"},
						{"class", "status"},
						{"type", kind},
						{"participant", "222@s.whatsapp.net"},
						{"recipient", "333:4@s.whatsapp.net"},
					}) {
					value, found := wa.node_attr(document.root, expected.key)
					testing.expect(t, found && value == expected.value)
				}

				_, nack := wa.node_attr(document.root, "error")
				_, offline_copied := wa.node_attr(document.root, "offline")
				testing.expect(t, !nack && !offline_copied)
				testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))
				testing.expect_value(t, f.store.revision, revision)
				testing.expect_value(t, f.store.durable_revision, durable)
				after := test_fixtures.negative_ack_disk(f)
				defer delete(after)

				testing.expect(t, bytes.equal(before, after), "status ACK must not mutate durable chat state")
			}
		}
	}
}

@(test)
status_ack_malformed_envelopes_fail_without_output_or_store_changes :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.frame_transport_clear(&f.socket.client.frames)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision

	for attrs in ([]([]wa.Binary_Node_Attribute) {
			{{"from", "status@broadcast"}},
			{{"id", "synthetic-id"}},
			{{"id", ""}, {"from", "status@broadcast"}},
			{{"id", "synthetic-id"}, {"from", ""}},
		}) {
		event, error := wa.socket_process_node(&f.socket, {tag = "status", attrs = attrs})

		testing.expect_value(t, error.kind, .Protocol_Error)
		testing.expect_value(t, event.kind, .None)
		testing.expect_value(t, wire.used, 0)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
	}
}

status_ack_failed_write :: proc(_: rawptr, _: []u8) -> (int, surf.WebSocket_Error) {
	return 0, {kind = .IO_Failed}
}

@(test)
status_ack_write_failure_is_propagated_without_chat_state_commit :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.socket_close(&f.socket)

	f.socket.websocket.write = wire_frames.writer(status_ack_failed_write)
	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	event, error := wa.socket_process_node(
		&f.socket,
		{tag = "status", attrs = {{"id", "synthetic-id"}, {"from", "status@broadcast"}}},
	)
	testing.expect_value(t, error.kind, .Session_Failed)
	testing.expect_value(t, error.session.kind, .Client_Failed)
	testing.expect_value(t, event.kind, .None)
	testing.expect_value(t, f.socket.phase, .Failed)
	testing.expect_value(t, f.store.revision, revision)
	testing.expect_value(t, f.store.durable_revision, durable)
	after := test_fixtures.negative_ack_disk(f)
	defer delete(after)

	testing.expect(t, bytes.equal(before, after))
}

@(test)
status_ack_legacy_broadcast_message_remains_transport_only :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.frame_transport_clear(&f.socket.client.frames)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	event, error := wa.socket_process_node(
		&f.socket,
		{tag = "message", attrs = {{"id", "synthetic-legacy-id"}, {"from", "status@broadcast"}, {"type", "media"}}},
	)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, event.kind, .None)
	plain: [2048]u8
	encoded := test_fixtures.send_id_wire_plain(&wire, plain[:])
	document, decode := wa.binary_node_decode(transmute([]u8)encoded)
	assert(decode.kind == .None)
	defer wa.binary_document_destroy(&document)

	class, found := wa.node_attr(document.root, "class")
	testing.expect(t, document.root.tag == "ack" && found && class == "message")
	_, viewed_type := wa.node_attr(document.root, "type")
	_, nack := wa.node_attr(document.root, "error")
	testing.expect(t, !viewed_type && !nack)
	testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))
	test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)
}

unsupported_enc_cipher := [1]u8{1}

unsupported_enc_node :: proc(kind: string, mixed, reverse, group: bool) -> wa.Binary_Node {
	node := wa.Binary_Node {
		tag = "message",
	}

	node.attrs = make([]wa.Binary_Node_Attribute, group ? 4 : 3)

	if group {
		copy(
			node.attrs,
			[]wa.Binary_Node_Attribute {
				{"id", "unsupported-content-id"},
				{"from", "123@g.us"},
				{"participant", "222:4@s.whatsapp.net"},
				{"type", "text"},
			},
		)
	} else {
		copy(
			node.attrs,
			[]wa.Binary_Node_Attribute {
				{"id", "unsupported-content-id"},
				{"from", "222@s.whatsapp.net"},
				{"type", "text"},
			},
		)
	}

	children := make([]wa.Binary_Node, mixed ? 2 : 1)
	unknown := mixed && reverse ? 1 : 0

	for &child, i in children {
		child.tag = "enc"
		child.attrs = make([]wa.Binary_Node_Attribute, 1)
		child.attrs[0] = {"type", i == unknown ? kind : "pkmsg"}

		child.content = unsupported_enc_cipher[:]
	}

	node.content = children

	return node
}

unsupported_enc_node_destroy :: proc(node: wa.Binary_Node) {
	children := node.content.([]wa.Binary_Node)

	for child in children {
		delete(child.attrs)
	}

	delete(children)
	delete(node.attrs)
}

unsupported_enc_case :: proc(t: ^testing.T, kind: string, mixed, reverse, group: bool) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	node := unsupported_enc_node(kind, mixed, reverse, group)
	defer unsupported_enc_node_destroy(node)

	// Reopen the actual durable state before each replay. Unsupported content
	// must not become a deduplicated success after reconnect.
	for _ in 0 ..< 3 {
		restored: wa.State_Store
		assert(wa.state_store_load(&restored, f.path, f.store.identity).kind == .None)
		wa.state_store_clear(&f.store)
		f.store = restored
		f.socket.phase = .Online
		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		event, error := wa.socket_process_node(&f.socket, node)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, event.kind, .None)
		testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))
		testing.expect_value(t, len(f.socket.deferred_retries), 0)
		test_fixtures.negative_ack_unchanged(t, f, before, revision, durable)

		if wire.used > 0 && f.socket.client.noise.write_counter == 1 {
			plain: [2048]u8
			encoded := test_fixtures.send_id_wire_plain(&wire, plain[:])
			doc, decoded := wa.binary_node_decode(transmute([]u8)encoded)
			assert(decoded.kind == .None)
			testing.expect_value(t, doc.root.tag, "ack")
			code, found := wa.node_attr(doc.root, "error")
			testing.expect(t, found)
			testing.expect_value(t, code, kind == "msmsg" ? "495" : "490")
			id, _ := wa.node_attr(doc.root, "id")
			testing.expect_value(t, id, "unsupported-content-id")
			wa.binary_document_destroy(&doc)
		} else {
			testing.expect(t, false, "exactly one negative ACK required")
		}

		wa.socket_close(&f.socket)
	}

	after := test_fixtures.negative_ack_disk(f)
	defer delete(after)

	testing.expect(t, bytes.equal(before, after))
}

@(test)
unsupported_encryption_never_success_marks_and_replay_is_bounded :: proc(t: ^testing.T) {
	for kind in ([]string{"msmsg", "future-cipher", ""}) {
		for group in ([]bool{false, true}) {
			unsupported_enc_case(t, kind, false, false, group)
		}
	}
}

@(test)
unsupported_encryption_rejects_mixed_children_before_any_ratchet_mutation :: proc(t: ^testing.T) {
	for kind in ([]string{"msmsg", "future-cipher"}) {
		for reverse in ([]bool{false, true}) {
			unsupported_enc_case(t, kind, true, reverse, true)
		}
	}
}

unsupported_enc_write_fail :: proc(data: rawptr, source: []u8) -> (int, surf.WebSocket_Error) {
	return 0, {kind = .IO_Failed}
}

@(test)
unsupported_encryption_failed_nack_does_not_commit_or_enqueue_retry :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	before := test_fixtures.negative_ack_disk(f)
	defer delete(before)

	revision, durable := f.store.revision, f.store.durable_revision
	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.socket_close(&f.socket)

	f.socket.websocket.write = wire_frames.writer(unsupported_enc_write_fail)
	node := unsupported_enc_node("msmsg", false, false, false)
	defer unsupported_enc_node_destroy(node)

	event, error := wa.socket_process_node(&f.socket, node)
	testing.expect(t, error.kind != .None)
	testing.expect_value(t, event.kind, .None)
	testing.expect_value(t, len(f.socket.deferred_retries), 0)
	// A write failure may fail the transport; durable content must remain exact.
	testing.expect_value(t, f.store.revision, revision)
	testing.expect_value(t, f.store.durable_revision, durable)
	after := test_fixtures.negative_ack_disk(f)
	defer delete(after)

	testing.expect(t, bytes.equal(before, after))
}

@(test)
unsupported_encryption_keeps_supported_distribution_order_and_controls_admissible :: proc(t: ^testing.T) {
	// Preflight must leave both packet orders for the existing two-pass Signal
	// decoder, and leave non-encrypted controls to their existing handler.
	supported := [3]wa.Binary_Node {
		{tag = "enc", attrs = {{"type", "skmsg"}}},
		{tag = "enc", attrs = {{"type", "pkmsg"}}},
		{tag = "enc", attrs = {{"type", "msg"}}},
	}

	testing.expect_value(t, wa.message_encryption_nack_reason({content = supported[:]}), u32(0))
	supported[0], supported[2] = supported[2], supported[0]
	testing.expect_value(t, wa.message_encryption_nack_reason({content = supported[:]}), u32(0))
	controls := [1]wa.Binary_Node{{tag = "unavailable"}}

	testing.expect_value(t, wa.message_encryption_nack_reason({content = controls[:]}), u32(0))
}

@(test)
history_redelivery_restores_receipt_after_reopening_store :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	from :: "222@s.whatsapp.net"
	id :: "history-receipt"
	name, e := wa.socket_inbox_key_store(&f.store, "", from, id)
	assert(e.kind == .None)
	defer delete(name)

	// Message.protocolMessage.historySyncNotification, with an empty notification.
	payload := []u8{0x62, 2, 0x32, 0}

	staged: wa.State_Store
	defer wa.state_store_clear(&staged)

	assert(wa.socket_store_clone(&staged, &f.store).kind == .None)
	receipt := false
	handled, committed := wa.socket_message_control_commit(&f.socket, &staged, name, "", payload, true, &receipt)
	testing.expect(t, handled && committed.kind == .None && receipt)
	identity := f.store.identity
	assert(wa.state_store_load(&f.store, f.path, identity).kind == .None)
	receipt = false
	node := wa.Binary_Node{tag = "message", attrs = []wa.Binary_Node_Attribute{{"from", from}, {"id", id}}}

	_, err := wa.socket_process_message(&f.socket, node, &receipt)
	testing.expect(t, err.kind == .None && receipt)
}

@(test)
private_voice_capture_survives_reopen :: proc(t: ^testing.T) {
	chat :: "111@s.whatsapp.net"
	alias :: "999@lid"
	ids := [2]string{"note-one", "note-two"}

	for capture in ([]bool{false, true}) {
		second: []u8
		f, first := inbound_alias_fixture(
			false,
			test_fixtures.codec_api_hex(test_fixtures.VOICE_1_PROTO),
			test_fixtures.codec_api_hex(test_fixtures.VOICE_2_PROTO),
			&second,
		)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(first)

		defer delete(second)

		for cipher, i in ([2][]u8{first, second}) {
			node := inbound_alias_node(cipher, i == 1, false)
			defer inbound_alias_node_destroy(node)

			node.attrs[0].value = ids[i]
			node.attrs[1] = {"t", "103" if i == 0 else "104"}

			event, recv := inbound_alias_process(f, node)
			assert(recv.kind == .None && event.message != nil)
			defer wa.socket_message_destroy(event.message)

			m := event.message
			testing.expect_value(
				t,
				wa.socket_complete_private_audio(&f.socket, m, "555@lid").kind,
				.Invalid_Config,
			)
			if capture {
				for _ in 0 ..< 2 {
					testing.expect_value(
						t,
						wa.socket_complete_private_audio(&f.socket, m, chat).kind,
						.None,
					)
				}
			} else {
				testing.expect_value(t, wa.socket_message_complete(&f.socket, m).kind, .None)
			}

			replay, e := inbound_alias_process(f, node)
			testing.expect(t, replay.kind == .None && e.kind == .None)
		}

		identity := f.store.identity
		wa.state_store_clear(&f.store)
		assert(wa.state_store_load(&f.store, f.path, identity).kind == .None)
		retained := 0
		for record in f.store.records {
			if record.kind == .Private_Audio {
				retained += 1
			}

			testing.expect(t, record.kind != .Inbox_Message)
		}

		testing.expect_value(t, retained, 2 if capture else 0)
		for id, i in ids {
			m, e := wa.load_private_audio(&f.store, alias, id)
			assert(e.kind == .None)
			if !capture {
				testing.expect(t, m == nil); continue
			}

			assert(m != nil)
			defer wa.socket_message_destroy(m)

			testing.expect(t, m.id == id && m.timestamp == u64(103 + i))
			state := test_fixtures.Download_State {
				encrypted = test_fixtures.codec_api_hex(
					test_fixtures.VOICE_1_CIPHER if i == 0 else test_fixtures.VOICE_2_CIPHER,
				),
			}

			context.user_ptr = &state
			f.socket.phase = .Online
			f.socket.config.http_execute = test_fixtures.download_http
			dst: [64]u8
			n, download := wa.socket_download_media(&f.socket, m, dst[:])
			testing.expect(
				t,
				download.kind == .None &&
				string(dst[:n]) ==
					("OggS synthetic voice 1" if i == 0 else "OggS synthetic voice 2"),
			)
		}
	}
}

@(test)
private_audio_capture_evicts_oldest_and_preserves_inbox_on_save_failure :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	chat :: "111@s.whatsapp.net"
	m := wa.Socket_Message {
		participant = chat,
		protobuf    = test_fixtures.codec_api_hex(test_fixtures.VOICE_1_PROTO),
	}

	for i in 0 ..= wa.MAX_CAPTURED_PRIVATE_AUDIO {
		id := fmt.aprintf("synthetic-%d", i)
		defer delete(id)

		m.id, m.timestamp = id, u64(100 + i)
		key, ke := wa.socket_inbox_key(&f.socket, "", chat, id)
		assert(ke.kind == .None)
		defer delete(key)

		assert(wa.socket_inbox_stage(&f.store, key, &m).kind == .None)
		if i == wa.MAX_CAPTURED_PRIVATE_AUDIO {
			f.socket.config.state_path = ""
			testing.expect(t, wa.socket_complete_private_audio(&f.socket, &m, chat).kind != .None)
			_, pending := wa.state_store_get(&f.store, .Inbox_Message, key)
			_, first := wa.state_store_get(
				&f.store,
				.Private_Audio,
				"111@s.whatsapp.net|synthetic-0",
			)
			testing.expect(t, pending && first)
			f.socket.config.state_path = f.path
		}

		assert(wa.socket_complete_private_audio(&f.socket, &m, chat).kind == .None)
	}

	retained := 0
	for record in f.store.records {
		if record.kind == .Private_Audio {
			retained += 1
		}
	}

	oldest, e := wa.load_private_audio(&f.store, chat, "synthetic-0")
	testing.expect(
		t,
		e.kind == .None && oldest == nil && retained == wa.MAX_CAPTURED_PRIVATE_AUDIO,
	)
}

retention_reload :: proc(f: ^test_fixtures.Negative_Ack_Fixture, store: ^wa.State_Store) {
	assert(wa.state_store_load(store, f.path, f.store.identity).kind == .None)
}

@(test)
prune_gives_up_a_send_left_unacknowledged_past_the_replay_window :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	created, known := wa.socket_outbound_created(&f.store, "owned-id")
	assert(known)
	// The boundary is strict: a send created exactly at the cutoff is kept.
	testing.expect(t, !wa.socket_outbound_expired(&f.store, "owned-id", created))
	testing.expect(t, wa.socket_outbound_expired(&f.store, "owned-id", created + 1))
	testing.expect(t, !wa.socket_outbound_expired(&f.store, "absent", created + 1))

	old_counter: [9]u8
	old_counter[0] = 2
	endian.unchecked_put_u64be(old_counter[1:], 1)
	assert(wa.state_store_set(&f.store, .Retry_Count, "out:owned-id|222:1@s.whatsapp.net", old_counter[:]).kind == .None)
	// A pending send without retained content has no recorded age.
	assert(wa.state_store_set(&f.store, .Outbound_Message, "no-content", []u8{1, 2, 3}).kind == .None)
	assert(wa.state_store_save(&f.store, f.path).kind == .None)

	window := time.Duration(wa.SOCKET_REPLAY_RETENTION_SECONDS) * time.Second
	at_cutoff := time.unix(i64(created), 0)
	assert(wa.socket_prune_state(&f.socket, time.time_add(at_cutoff, window)).kind == .None)
	_, pending := wa.state_store_get(&f.store, .Outbound_Message, "owned-id")
	_, counter := wa.state_store_get(&f.store, .Retry_Count, "out:owned-id|222:1@s.whatsapp.net")
	testing.expect(t, pending && counter, "an unexpired send must keep its wire and retry counter")

	assert(wa.socket_prune_state(&f.socket, time.time_add(at_cutoff, window + time.Second)).kind == .None)
	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	retention_reload(f, &reopened)

	for store in ([]^wa.State_Store{&f.store, &reopened}) {
		_, wire := wa.state_store_get(store, .Outbound_Message, "owned-id")
		_, content := wa.state_store_get(store, .Outbound_Content, "owned-id")
		_, retries := wa.state_store_get(store, .Retry_Count, "out:owned-id|222:1@s.whatsapp.net")
		_, unaged := wa.state_store_get(store, .Outbound_Message, "no-content")
		testing.expect(t, !wire && !content && !retries, "the expired send left records behind")
		testing.expect(t, unaged, "a send without a recorded age must be kept")
	}
}

@(test)
prune_removes_consumed_prekey_markers_once_the_key_file_agrees :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	credentials, generated := wa.device_credentials_generate()
	assert(generated == .None)
	defer wa.device_credentials_clear(&credentials)

	assert(wa.prekey_store_init(&f.prekeys, &credentials).kind == .None)
	defer wa.prekey_store_clear(&f.prekeys)

	assert(wa.prekey_store_generate(&f.prekeys, 2).kind == .None)
	f.socket.config.prekey_path = fmt.aprintf("%s/prekeys", f.directory)
	defer delete(f.socket.config.prekey_path)

	// Key 1 is still in the key file. Key 7 is already gone from it.
	for name in ([]string{"1", "7"}) {
		assert(wa.state_store_set(&f.store, .Consumed_Prekey, name, []u8{1}).kind == .None)
	}

	assert(wa.state_store_save(&f.store, f.path).kind == .None)
	now := time.now()
	// The key file has unsaved changes, so no marker is settled yet.
	assert(f.prekeys.durable_revision != f.prekeys.revision)
	assert(wa.socket_prune_state(&f.socket, now).kind == .None)
	_, unsettled := wa.state_store_get(&f.store, .Consumed_Prekey, "7")
	testing.expect(t, unsettled)

	// Marker 7 goes. The commit then removes key 1 from the key file, which
	// settles marker 1 for the following prune.
	assert(wa.prekey_store_save(f.socket.config.prekey_path, &f.prekeys).kind == .None)
	assert(wa.socket_prune_state(&f.socket, now).kind == .None)
	_, first_round := wa.state_store_get(&f.store, .Consumed_Prekey, "1")
	_, removed := wa.state_store_get(&f.store, .Consumed_Prekey, "7")
	testing.expect(t, first_round && !removed)
	testing.expect(t, wa.prekey_store_get(&f.prekeys, 1) == nil && wa.prekey_store_get(&f.prekeys, 2) != nil)
	testing.expect_value(t, f.prekeys.durable_revision, f.prekeys.revision)

	assert(wa.socket_prune_state(&f.socket, now).kind == .None)
	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	retention_reload(f, &reopened)
	testing.expect_value(t, len(wa.state_store_kind_positions(&reopened, .Consumed_Prekey)), 0)
	_, wire := wa.state_store_get(&reopened, .Outbound_Message, "owned-id")
	testing.expect(t, wire)
}

@(test)
staging_near_the_record_limit_drops_the_oldest_deduplication_markers :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	name: [16]u8
	stamp: [8]u8
	markers := wa.MAX_STATE_RECORDS - wa.SOCKET_RECORD_HEADROOM - len(f.store.records)

	// Ascending names append to the index. Marker i was processed at second i + 1.
	for index in 0 ..< markers {
		endian.unchecked_put_u64be(stamp[:], u64(index + 1))
		assert(wa.state_store_set(&f.store, .Processed_Message, fmt.bprintf(name[:], "m%07d", index), stamp[:]).kind == .None)
	}

	candidate: wa.State_Store
	defer wa.state_store_clear(&candidate)

	// Exactly at the headroom boundary nothing is dropped.
	assert(wa.socket_store_clone(&candidate, &f.store).kind == .None)
	testing.expect_value(t, len(candidate.records), len(f.store.records))
	testing.expect_value(t, candidate.revision, f.store.revision)

	assert(wa.state_store_set(&f.store, .Session, "one-more", []u8{1}).kind == .None)
	before := len(f.store.records)
	assert(wa.socket_store_clone(&candidate, &f.store).kind == .None)
	testing.expect_value(t, len(f.store.records), before)
	testing.expect_value(t, len(candidate.records), before - wa.SOCKET_MARKER_EVICTION_BATCH)
	testing.expect_value(t, candidate.revision, f.store.revision + 1)

	for index in ([]int{0, wa.SOCKET_MARKER_EVICTION_BATCH - 1, wa.SOCKET_MARKER_EVICTION_BATCH, markers - 1}) {
		_, kept := wa.state_store_get(&candidate, .Processed_Message, fmt.bprintf(name[:], "m%07d", index))
		testing.expect_value(t, kept, index >= wa.SOCKET_MARKER_EVICTION_BATCH)
	}

	_, session := wa.state_store_get(&candidate, .Session, "one-more")
	_, wire := wa.state_store_get(&candidate, .Outbound_Message, "owned-id")
	testing.expect(t, session && wire, "only deduplication markers may be dropped")
	// The candidate now accepts the inserts a received message needs.
	testing.expect_value(t, wa.state_store_set(&candidate, .Inbox_Message, "new", []u8{1}).kind, wa.State_Error_Kind.None)
}

@(test)
oversized_retry_receipt_is_not_queued :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	defer {
		for &document in f.socket.deferred_retries {
			wa.binary_document_destroy(&document)
		}

		delete(f.socket.deferred_retries)
	}

	payload := make([]u8, wa.SOCKET_DEFERRED_RETRY_MAX_SIZE)
	defer delete(payload)

	attrs := []wa.Binary_Node_Attribute{{"id", "retry"}, {"type", "retry"}}

	// The payload alone reaches the limit, so the encoded receipt exceeds it.
	oversized := wa.socket_defer_retry(&f.socket, {tag = "receipt", attrs = attrs, content = payload})
	testing.expect_value(t, oversized.kind, wa.Socket_Error_Kind.Queue_Full)
	testing.expect_value(t, len(f.socket.deferred_retries), 0)
	accepted := wa.socket_defer_retry(&f.socket, {tag = "receipt", attrs = attrs, content = payload[:len(payload) - 64]})
	testing.expect_value(t, accepted.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, len(f.socket.deferred_retries), 1)
}

@(test)
peer_records_unused_for_the_configured_period_are_evicted_and_pins_kept :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	ACTIVE :: "111@s.whatsapp.net"
	IDLE :: "222@s.whatsapp.net"
	retention := 30 * 24 * time.Hour
	start := time.unix(1_800_000_000, 0)

	records := []wa.State_Record {
		{.Session, ACTIVE, {1}},
		{.Session, IDLE, {2}},
		{.Session, IDLE + "#0a0b", {3}},
		{.Identity, ACTIVE, {4}},
		{.Identity, IDLE, {5}},
		{.Sender_Key, "123@g.us|" + ACTIVE, {6}},
		{.Sender_Key, "123@g.us|" + IDLE, {7}},
		{.Sender_Key_Membership, "123@g.us|" + IDLE, {8}},
		{.Contact_Profile, ACTIVE, {'A'}},
		{.Contact_Profile, IDLE, {'I'}},
	}

	for record in records {
		assert(wa.state_store_set(&f.store, record.kind, record.name, record.data).kind == .None)
	}

	// With no period configured nothing is tracked and nothing is removed.
	assert(wa.socket_peer_touch(&f.socket, &f.store, wa.PEER_ACTIVITY_SESSION, ACTIVE, start).kind == .None)
	assert(wa.socket_prune_state(&f.socket, time.time_add(start, 10 * retention)).kind == .None)
	testing.expect_value(t, len(wa.state_store_kind_positions(&f.store, .Peer_Activity)), 0)

	for record in records {
		_, found := wa.state_store_get(&f.store, record.kind, record.name)
		testing.expect(t, found, record.name)
	}

	// The first prune with a period starts the clock for existing records.
	f.socket.config.peer_record_retention = retention
	assert(wa.socket_prune_state(&f.socket, start).kind == .None)
	testing.expect_value(t, len(wa.state_store_kind_positions(&f.store, .Peer_Activity)), 6)
	_, archive_tracked := wa.state_store_get(&f.store, .Peer_Activity, "s:" + IDLE + "#0a0b")
	testing.expect(t, !archive_tracked)

	// Within a day a second use does not rewrite the record.
	revision := f.store.revision
	assert(wa.socket_peer_touch(&f.socket, &f.store, wa.PEER_ACTIVITY_SESSION, ACTIVE, time.time_add(start, time.Hour)).kind == .None)
	testing.expect_value(t, f.store.revision, revision)
	later := time.time_add(start, 20 * 24 * time.Hour)

	for entry in ([][2]string {
		{wa.PEER_ACTIVITY_SESSION, ACTIVE},
		{wa.PEER_ACTIVITY_SENDER_KEY, "123@g.us|" + ACTIVE},
		{wa.PEER_ACTIVITY_PROFILE, ACTIVE},
	}) {
		assert(wa.socket_peer_touch(&f.socket, &f.store, entry[0], entry[1], later).kind == .None)
	}

	// An activity record whose target is gone is dropped at the next prune.
	assert(wa.state_store_set(&f.store, .Peer_Activity, "s:333@s.whatsapp.net", []u8{0, 0, 0, 0, 255, 255, 255, 255}).kind == .None)
	assert(wa.state_store_save(&f.store, f.path).kind == .None)

	// Exactly one period after its last use a record is still kept.
	assert(wa.socket_prune_state(&f.socket, time.time_add(start, retention)).kind == .None)
	_, at_boundary := wa.state_store_get(&f.store, .Session, IDLE)
	_, orphan := wa.state_store_get(&f.store, .Peer_Activity, "s:333@s.whatsapp.net")
	testing.expect(t, at_boundary && !orphan)

	assert(wa.socket_prune_state(&f.socket, time.time_add(start, retention + time.Second)).kind == .None)
	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	retention_reload(f, &reopened)

	for record in records {
		_, found := wa.state_store_get(&reopened, record.kind, record.name)
		idle := strings.contains(record.name, IDLE)
		testing.expect_value(t, found, !idle || record.kind == .Identity)
	}

	testing.expect_value(t, len(wa.state_store_kind_positions(&reopened, .Peer_Activity)), 3)

	settings, invalid := wa.socket_connect_settings({peer_record_retention = 24 * time.Hour})
	testing.expect_value(t, invalid.kind, wa.Socket_Error_Kind.Invalid_Config)
	settings, invalid = wa.socket_connect_settings({peer_record_retention = retention})
	testing.expect(t, invalid.kind == .None && settings.peer_record_retention == retention)
}

// The success path's last positive-size allocation is the owned plaintext copy.
// Earlier rejects can fail inside decrypt; those must not look like an empty delivery.
@(test)
owned_plaintext_allocation_failure_refuses_the_message :: proc(t: ^testing.T) {
	allocations := 0

	for reject := 0; reject <= allocations; reject += 1 {
		f, encrypted := inbound_alias_fixture(false)
		defer test_fixtures.negative_ack_destroy(f)

		defer delete(encrypted)

		fault := Group_Allocation_Fault{backing = context.allocator, reject = reject}
		context.allocator = {procedure = group_allocate, data = &fault}
		payload: []u8
		err := wa.socket_message_child_decrypt(
			&f.socket,
			{tag = "enc", content = encrypted},
			"",
			"111:1@s.whatsapp.net",
			"111:1@s.whatsapp.net",
			"msg",
			&payload,
		)
		context.allocator = fault.backing
		defer if payload != nil {
			crypto.zero_explicit(raw_data(payload), len(payload))
			delete(payload)
		}

		if reject == 0 {
			allocations = fault.calls
			testing.expect(t, allocations > 1)
			testing.expect_value(t, err.kind, .None)
			testing.expect(t, payload != nil)
			parsed, decode_error := wa.text_message_decode(payload)
			testing.expect_value(t, decode_error, .None)
			testing.expect_value(t, parsed.kind, .Conversation)
			testing.expect_value(t, parsed.text, "synthetic inbound alias")
		} else if reject == 1 || reject == allocations {
			testing.expect_value(t, err.kind, .Allocation_Failed)
			testing.expect_value(t, err.allocation, .Out_Of_Memory)
			testing.expect(t, payload == nil)
		} else {
			testing.expect(t, payload != nil || err.kind != .None)
		}
	}
}

Duplicate_Allocation_Counter :: struct {
	backing:         mem.Allocator,
	calls, largest:  int,
}

duplicate_allocation_allocator :: proc(counter: ^Duplicate_Allocation_Counter) -> mem.Allocator {
	return {procedure = duplicate_allocate, data = counter}
}

duplicate_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	counter := cast(^Duplicate_Allocation_Counter)data
	growing :: bit_set[mem.Allocator_Mode]{.Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed}

	if size > 0 && mode in growing {
		counter.calls += 1

		if size > counter.largest {
			counter.largest = size
		}
	}

	return counter.backing.procedure(counter.backing.data, mode, size, alignment, old, old_size, loc)
}

duplicate_message_node :: proc(id: string, attrs: ^[2]wa.Binary_Node_Attribute) -> wa.Binary_Node {
	attrs^ = {
		{"id", id},
		{"from", "111:1@s.whatsapp.net"},
	}

	return {tag = "message", attrs = attrs[:]}
}

// Neighbor inbound-alias fixtures use this processed key for 111:1.
DUPLICATE_PROCESSED_KEY :: "|111:1@s.whatsapp.net|owa427-inbound"
DUPLICATE_INBOX_KEY :: "|111:1@s.whatsapp.net|owa427-inbox"

@(test)
duplicate_processed_marker_returns_before_the_store_is_cloned :: proc(t: ^testing.T) {
	counter := Duplicate_Allocation_Counter {
		backing = context.allocator,
	}

	context.allocator = duplicate_allocation_allocator(&counter)

	defer context.allocator = counter.backing

	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	// Enough sessions that a clone reserves a buffer bigger than the inbox key.
	for index in 0 ..< 64 {
		name := fmt.aprintf("session-%02d", index)
		payload := [1]u8{u8(index)}
		assert(wa.state_store_set(&f.store, .Session, name, payload[:]).kind == .None)
		delete(name)
	}

	history_marker := [9]u8{8 = 1}
	owned := [1]u8{1}
	assert(
		wa.state_store_set(&f.store, .Processed_Message, DUPLICATE_PROCESSED_KEY, history_marker[:]).kind ==
		.None,
	)
	assert(wa.state_store_set(&f.store, .Inbox_Message, DUPLICATE_INBOX_KEY, owned[:]).kind == .None)
	revision := f.store.revision
	records := len(f.store.records)
	store_buffer := records * size_of(wa.State_Record)
	duplicate_attrs, fresh_attrs, inbox_attrs: [2]wa.Binary_Node_Attribute
	duplicate_node := duplicate_message_node("owa427-inbound", &duplicate_attrs)
	fresh_node := duplicate_message_node("owa427-fresh", &fresh_attrs)
	inbox_node := duplicate_message_node("owa427-inbox", &inbox_attrs)
	counter.calls = 0
	counter.largest = 0
	key, key_error := wa.socket_inbox_key_store(&f.store, "", "111:1@s.whatsapp.net", "owa427-inbound")
	key_calls := counter.calls
	defer delete(key)

	testing.expect_value(t, key_error.kind, .None)
	testing.expect_value(t, key, DUPLICATE_PROCESSED_KEY)
	testing.expect(t, key_calls > 0)
	counter.calls = 0
	counter.largest = 0
	fresh, fresh_error := wa.socket_process_message(&f.socket, fresh_node, nil)
	fresh_calls := counter.calls
	fresh_largest := counter.largest
	testing.expect_value(t, fresh.kind, .None)
	testing.expect_value(t, fresh_error.kind, .Protocol_Error)
	testing.expect_value(t, f.store.revision, revision)
	testing.expect_value(t, len(f.store.records), records)
	counter.calls = 0
	counter.largest = 0
	history := false
	event, error := wa.socket_process_message(&f.socket, duplicate_node, &history)
	duplicate_calls := counter.calls
	duplicate_largest := counter.largest
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, event.kind, .None)
	testing.expect(t, history)
	testing.expect(t, duplicate_calls < fresh_calls)
	// Measured on a correct run: 4 allocations, the same as the read-only key
	// for this phone address. The marker read adds none. That is fewer than 5.
	// Fail when the count exceeds that key cost plus two.
	testing.expect(t, duplicate_calls <= key_calls + 2)
	testing.expect(t, duplicate_largest < store_buffer)
	testing.expect(t, fresh_largest >= store_buffer)
	_, second_owner := wa.state_store_get(&f.store, .Inbox_Message, DUPLICATE_PROCESSED_KEY)
	testing.expect(t, !second_owner)
	testing.expect_value(t, f.store.revision, revision)
	testing.expect_value(t, len(f.store.records), records)
	counter.calls = 0
	counter.largest = 0
	history = true
	inbox_event, inbox_error := wa.socket_process_message(&f.socket, inbox_node, &history)
	inbox_calls := counter.calls
	testing.expect_value(t, inbox_error.kind, .None)
	testing.expect_value(t, inbox_event.kind, .None)
	testing.expect(t, history)
	testing.expect(t, inbox_calls <= key_calls + 2)
	_, inbox := wa.state_store_get(&f.store, .Inbox_Message, DUPLICATE_INBOX_KEY)
	testing.expect(t, inbox)
	testing.expect_value(t, len(f.store.records), records)
	testing.expect_value(t, f.store.revision, revision)
}

alias_stage_case :: proc(t: ^testing.T, stored: bool) {
	fixture := identity_api_fixture()
	defer identity_api_fixture_destroy(fixture)

	payload := [3]u8{9, 8, 7}
	assert(wa.state_store_set(&fixture.store, .Session, "999:1@lid", payload[:]).kind == .None)

	if stored {
		assert(wa.socket_lid_mapping_stage(&fixture.store, "111@s.whatsapp.net", "999@lid").kind == .None)
	}

	candidate: wa.State_Store
	defer wa.state_store_clear(&candidate)

	assert(wa.socket_store_clone(&candidate, &fixture.store).kind == .None)
	before := len(candidate.records)
	cipher := [1]u8{1}
	node := inbound_alias_node(cipher[:], true, false)
	defer inbound_alias_node_destroy(node)

	error := wa.socket_message_alias_stage(&candidate, &fixture.store, node, "999:1@lid")
	testing.expect_value(t, error.kind, .None)
	old_session, old_found := wa.state_store_get(&candidate, .Session, "999:1@lid")
	new_session, new_found := wa.state_store_get(&candidate, .Session, "111:1@s.whatsapp.net")

	if stored {
		testing.expect_value(t, len(candidate.records), before)
		testing.expect(t, old_found && bytes.equal(old_session, payload[:]))
		testing.expect(t, !new_found)

		return
	}

	testing.expect(t, !old_found)
	testing.expect(t, new_found && bytes.equal(new_session, payload[:]))
}

@(test)
unchanged_sender_alias_does_not_migrate_sessions :: proc(t: ^testing.T) {
	alias_stage_case(t, true)
}

@(test)
new_sender_alias_renames_the_prepared_session :: proc(t: ^testing.T) {
	alias_stage_case(t, false)
}

inbox_stage_min :: proc(socket: ^wa.Socket, id: string) -> wa.Socket_Error {
	name, name_error := wa.socket_inbox_key(socket, "", "222@s.whatsapp.net", id)

	if name_error.kind != .None {
		return name_error
	}
	defer delete(name)

	node := wa.Binary_Node {
		tag     = "message",
		attrs   = []wa.Binary_Node_Attribute {
			{"from", ""},
			{"participant", "222@s.whatsapp.net"},
			{"id", id},
			{"t", "1"},
			{"own", "0"},
			{"offline", "0"},
		},
		content = []u8{1},
	}
	measured, size_error := wa.binary_node_encode(nil, node)

	if size_error.kind != .Destination_Undersized {
		return {kind = .Binary_Failed, binary = size_error}
	}

	data := make([]u8, measured)
	defer delete(data)

	_, encoded := wa.binary_node_encode(data, node)

	if encoded.kind != .None {
		return {kind = .Binary_Failed, binary = encoded}
	}

	state_error := wa.state_store_set(socket.store, .Inbox_Message, name, data)

	if state_error.kind != .None {
		return {kind = .State_Failed, state = state_error}
	}

	return {}
}

inbox_stage_many :: proc(socket: ^wa.Socket, count: int) -> wa.Socket_Error {
	id_buf: [16]u8

	for index in 0 ..< count {
		id := fmt.bprintf(id_buf[:], "i%04d", index)

		if stage_error := inbox_stage_min(socket, id); stage_error.kind != .None {
			return stage_error
		}
	}

	return {}
}

inbox_queue_unread :: proc(socket: ^wa.Socket) -> int {
	if socket.queue_head >= len(socket.queue) {
		return 0
	}

	return len(socket.queue) - socket.queue_head
}

@(test)
inbox_restore_returns_three_records_in_store_order :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer {
		wa.socket_close(&f.socket)
		test_fixtures.negative_ack_destroy(f)
	}

	assert(inbox_stage_many(&f.socket, 3).kind == .None)
	assert(wa.socket_inbox_restore(&f.socket).kind == .None)
	testing.expect_value(t, inbox_queue_unread(&f.socket), 3)

	for index in 0 ..< 3 {
		event, read_error := wa.socket_read(&f.socket)
		testing.expect_value(t, read_error.kind, .None)
		testing.expect(t, event.message != nil)

		if event.message == nil {
			return
		}

		id_buf: [16]u8
		id := fmt.bprintf(id_buf[:], "i%04d", index)
		testing.expect_value(t, event.message.id, id)
		wa.socket_message_destroy(event.message)
	}
}

@(test)
inbox_restore_refills_the_row_past_the_live_cap_once :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer {
		wa.socket_close(&f.socket)
		test_fixtures.negative_ack_destroy(f)
	}

	assert(inbox_stage_many(&f.socket, 1025).kind == .None)
	assert(wa.socket_inbox_restore(&f.socket).kind == .None)
	testing.expect_value(t, inbox_queue_unread(&f.socket), 1024)
	testing.expect_value(t, f.socket.queue[0].id, "i0000")
	testing.expect_value(t, f.socket.queue[1023].id, "i1023")

	for index in 0 ..< 1024 {
		event, read_error := wa.socket_read(&f.socket)
		testing.expect_value(t, read_error.kind, .None)
		testing.expect(t, event.message != nil)

		if event.message == nil {
			return
		}

		id_buf: [16]u8
		id := fmt.bprintf(id_buf[:], "i%04d", index)
		testing.expect_value(t, event.message.id, id)
		testing.expect(t, event.message.id != "i1024")
		wa.socket_message_destroy(event.message)
	}

	testing.expect_value(t, inbox_queue_unread(&f.socket), 0)
	event, read_error := wa.socket_read(&f.socket)
	testing.expect_value(t, read_error.kind, .None)
	testing.expect(t, event.message != nil)

	if event.message == nil {
		return
	}

	defer wa.socket_message_destroy(event.message)

	testing.expect_value(t, event.message.id, "i1024")
	testing.expect_value(t, inbox_queue_unread(&f.socket), 0)
}

@(test)
inbox_live_enqueue_still_fails_at_the_cap :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer {
		wa.socket_close(&f.socket)
		test_fixtures.negative_ack_destroy(f)
	}

	for index in 0 ..< 1024 {
		id_buf: [16]u8
		id := fmt.bprintf(id_buf[:], "q%04d", index)
		message, message_error := wa.socket_message_new("", "222@s.whatsapp.net", id, []u8{1}, false, 1)
		assert(message_error.kind == .None)

		enqueue_error := wa.socket_query_message_enqueue(&f.socket, {kind = .Message, message = message})
		testing.expect_value(t, enqueue_error.kind, .None)

		if enqueue_error.kind != .None {
			return
		}
	}

	extra, extra_error := wa.socket_message_new("", "222@s.whatsapp.net", "q1024", []u8{1}, false, 1)
	assert(extra_error.kind == .None)
	enqueue_error := wa.socket_query_message_enqueue(&f.socket, {kind = .Message, message = extra})
	testing.expect_value(t, enqueue_error.kind, .Queue_Full)
	testing.expect_value(t, f.socket.phase, .Failed)
}

// Same synthetic peers as inbound_alias_fixture, stopped on the first prekey
// message so no session or identity pin exists yet.
inbound_unpinned_prekey :: proc() -> (
	f: ^test_fixtures.Negative_Ack_Fixture,
	encrypted: []u8,
	sender_public: [32]u8,
) {
	f = test_fixtures.negative_ack_fixture()
	sender := inbound_alias_local(0, 100)
	receiver := inbound_alias_local(96, 200)
	sender_public = wa.signal_curve_public(sender.identity_private)
	receiver_public := wa.signal_curve_public(receiver.identity_private)
	bundle := wa.Signal_Prekey_Bundle {
		registration_id      = receiver.registration_id,
		identity_public      = receiver_public,
		signed_prekey_id     = receiver.signed_prekey_id,
		signed_prekey_public = wa.signal_curve_public(receiver.signed_prekey_private),
		has_prekey           = true,
		prekey_id            = receiver.prekey_id,
		prekey_public        = wa.signal_curve_public(receiver.prekey_private),
	}

	signed: [33]u8
	signed[0] = 5
	copy(signed[1:], bundle.signed_prekey_public[:])
	signature, sign_error := wa.signal_curve_sign(receiver.identity_private, signed[:])
	assert(sign_error == .None)
	bundle.signed_prekey_signature = signature
	session: wa.Signal_Session
	defer wa.signal_session_clear(&session)

	assert(
		wa.signal_session_init_initiator(
			&session,
			sender.identity_private,
			sender.registration_id,
			bundle,
			receiver_public,
		).kind ==
		.None,
	)

	plain, wire: [4096]u8
	length, message_error := wa.text_message_encode(
		plain[:],
		{kind = .Conversation, text = "synthetic unpinned prekey"},
	)
	assert(message_error == .None)
	plain[length] = 1
	kind, size, error := wa.signal_session_encrypt(&session, wire[:], plain[:length + 1], receiver_public)
	assert(error.kind == .None && kind == .Prekey)
	encrypted = make([]u8, size)
	copy(encrypted, wire[:size])
	f.auth.credentials.identity_private = receiver.identity_private
	f.auth.credentials.registration_id = receiver.registration_id
	f.auth.credentials.signed_prekey_private = receiver.signed_prekey_private
	f.auth.credentials.signed_prekey_id = receiver.signed_prekey_id
	f.auth.account.jid_size = copy(f.auth.account.jid[:], "222:1@s.whatsapp.net")
	f.prekeys.initialized = true
	f.prekeys.identity_public = receiver_public
	f.prekeys.count = 1
	f.prekeys.next_id = receiver.prekey_id + 1
	f.prekeys.revision = 1
	f.prekeys.durable_revision = 1
	f.prekeys.keys[0] = {
		id      = receiver.prekey_id,
		private = receiver.prekey_private,
		public  = bundle.prekey_public,
		status  = .Published,
	}

	f.socket.config.prekey_path = fmt.aprintf("%s/prekeys", f.directory)

	return
}

@(test)
inbound_unpinned_prekey_stores_identity_only_when_first_contact_is_allowed :: proc(t: ^testing.T) {
	f, encrypted, sender_public := inbound_unpinned_prekey()
	defer test_fixtures.negative_ack_destroy(f)

	defer delete(encrypted)

	defer delete(f.socket.identity_changes)

	defer delete(f.socket.config.prekey_path)

	address := "111:1@s.whatsapp.net"
	node := inbound_alias_node(encrypted, false, false)
	defer inbound_alias_node_destroy(node)

	node.content.([]wa.Binary_Node)[0].attrs[0].value = "pkmsg"
	f.socket.config.require_pinned_identity = true
	_, pinned_before := wa.state_store_get(&f.store, .Identity, address)
	testing.expect(t, !pinned_before)
	event, error := inbound_alias_process(f, node)
	testing.expect_value(t, error.kind, .Identity_Changed)
	testing.expect_value(t, event.kind, .None)
	_, pinned_closed := wa.state_store_get(&f.store, .Identity, address)
	testing.expect(t, !pinned_closed)
	trusted: [32]u8
	copy(trusted[:], sender_public[:])
	session: wa.Signal_Session
	defer wa.signal_session_clear(&session)

	stage_error := wa.socket_pairwise_decryption_stage(
		&f.socket,
		address,
		address,
		&session,
		&trusted,
		false,
		false,
		0,
	)
	testing.expect_value(t, stage_error.kind, .Identity_Changed)
	_, pinned_stage := wa.state_store_get(&f.store, .Identity, address)
	testing.expect(t, !pinned_stage)
	f.socket.config.require_pinned_identity = false
	opened, open_error := inbound_alias_process(f, node)
	testing.expect_value(t, open_error.kind, .None)
	testing.expect_value(t, opened.kind, .Message)

	if opened.message != nil {
		wa.socket_message_destroy(opened.message)
	}

	stored, found := wa.state_store_get(&f.store, .Identity, address)
	testing.expect(t, found && len(stored) == 32 && bytes.equal(stored, sender_public[:]))
}

// Messages from servers this library never processes are acknowledged once,
// without a receipt or chat state, so the server stops redelivering them.
// Malformed and hosted senders still fail as protocol errors.
@(test)
unsupported_sender_message_is_acknowledged_without_receipt :: proc(t: ^testing.T) {
	cases := [?]struct {
		from:         string,
		acknowledged: bool,
	} {
		{"120363000000000001@newsletter", true},
		{"13135550002@bot", true},
		{"1234567890@broadcast", true},
		{"15550003@interop", true},
		{"15550004@hosted", false},
		{"newsletter", false},
		{"15550005@", false},
	}

	for c in cases {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		defer wa.socket_close(&f.socket)

		before := test_fixtures.negative_ack_disk(f)
		defer delete(before)

		revision, durable := f.store.revision, f.store.durable_revision
		children := []wa.Binary_Node{{tag = "enc", attrs = {{"v", "2"}, {"type", "msg"}}, content = []u8{1, 2, 3}}}
		node := wa.Binary_Node {
			tag     = "message",
			attrs   = {{"id", "3EB0SYNTHETIC"}, {"from", c.from}, {"type", "text"}},
			content = children,
		}

		event, error := wa.socket_process_node(&f.socket, node)
		testing.expect_value(t, event.kind, .None)
		test_fixtures.ack_routing_unchanged(t, f, before, revision, durable)

		if !c.acknowledged {
			testing.expectf(t, error.kind == .Protocol_Error, "%s: %v", c.from, error.kind)
			testing.expect_value(t, wire.used, 0)
			continue
		}

		testing.expectf(t, error.kind == .None, "%s: %v", c.from, error.kind)
		testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))

		if wire.used == 0 {
			continue
		}

		plain: [2048]u8
		encoded := test_fixtures.send_id_wire_plain(&wire, plain[:])
		document, decode := wa.binary_node_decode(transmute([]u8)encoded)
		testing.expect_value(t, decode.kind, .None)
		defer wa.binary_document_destroy(&document)

		class, _ := wa.node_attr(document.root, "class")
		to, _ := wa.node_attr(document.root, "to")
		_, nack := wa.node_attr(document.root, "error")
		testing.expect(t, document.root.tag == "ack" && class == "message" && to == c.from && !nack)
	}
}

// An <unavailable> placeholder is acknowledged without a delivery receipt, as
// whatsmeow and Baileys do: no message reached this device.
@(test)
unavailable_placeholder_is_acknowledged_without_a_delivery_receipt :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	wire: test_fixtures.Send_Id_Wire
	test_fixtures.send_id_wire_connect(&f.socket, &wire)
	defer wa.socket_close(&f.socket)

	f.auth.account.jid_size = copy(f.auth.account.jid[:], "111:1@s.whatsapp.net")
	children := []wa.Binary_Node{{tag = "unavailable", attrs = {{"type", "view_once"}}}}
	node := wa.Binary_Node {
		tag     = "message",
		attrs   = {{"id", "3EB0UNAVAILABLE"}, {"from", "222@s.whatsapp.net"}, {"type", "media"}, {"t", "1700000000"}},
		content = children,
	}

	event, error := wa.socket_process_node(&f.socket, node)
	testing.expect_value(t, error.kind, wa.Socket_Error_Kind.None)
	testing.expect_value(t, event.kind, wa.Socket_Event_Kind.None)
	testing.expect_value(t, f.socket.client.noise.write_counter, u64(1))
	if f.socket.client.noise.write_counter != 1 {
		return
	}

	plain: [512]u8
	document, decode := wa.binary_node_decode(transmute([]u8)test_fixtures.send_id_wire_plain(&wire, plain[:]))
	testing.expect_value(t, decode.kind, wa.Binary_Node_Error_Kind.None)
	defer wa.binary_document_destroy(&document)

	class, _ := wa.node_attr(document.root, "class")
	testing.expect(t, document.root.tag == "ack" && class == "message")
}

// Our own message from another device, to a contact on the hosted servers:
// the sender receipt names that contact, as whatsmeow and Baileys do, and
// not this account.
@(test)
sender_receipt_keeps_a_hosted_recipient :: proc(t: ^testing.T) {
	for recipient in ([]string{"555@hosted", "777@hosted.lid", "555@s.whatsapp.net"}) {
		f := test_fixtures.negative_ack_fixture()
		defer test_fixtures.negative_ack_destroy(f)

		own := "111:1@s.whatsapp.net"
		f.auth.account.jid_size = copy(f.auth.account.jid[:], own)
		wire: test_fixtures.Send_Id_Wire
		test_fixtures.send_id_wire_connect(&f.socket, &wire)
		defer wa.frame_transport_clear(&f.socket.client.frames)

		attrs := []wa.Binary_Node_Attribute{{"id", "own-hosted"}, {"from", "111:2@s.whatsapp.net"}, {"recipient", recipient}}
		testing.expect_value(t, wa.socket_send_delivery_receipt(&f.socket, {tag = "message", attrs = attrs}).kind, wa.Socket_Error_Kind.None)
		plain: [2048]u8
		document, decoded := wa.binary_node_decode(transmute([]u8)test_fixtures.send_id_wire_plain(&wire, plain[:]))
		testing.expect_value(t, decoded.kind, wa.Binary_Node_Error_Kind.None)
		defer wa.binary_document_destroy(&document)

		for expected in ([]wa.Binary_Node_Attribute{{"recipient", recipient}, {"to", "111:2@s.whatsapp.net"}, {"type", "sender"}}) {
			value, found := wa.node_attr(document.root, expected.key)
			testing.expectf(t, found && value == expected.value, "%s=%s for %s", expected.key, value, recipient)
		}
	}
}
