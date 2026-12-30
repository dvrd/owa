package whatsapp

import "core:bytes"
import "core:log"
import "core:strings"
import "core:time"

// Contact identity key changes. WhatsApp accepts a contact's new key when the
// contact reinstalls or moves to a new phone, and shows a notice in the chat.
// whatsmeow (AutoTrustIdentity, on by default) does the same: on a changed key
// it drops that device's identity and session and decrypts again, and on the
// server's encrypt notice it drops the number's identities and sessions and
// issues its privacy token again. Strict mode keeps the old pin until the
// application calls socket_trust_identity.

MAX_IDENTITY_CHANGES :: 256
MAX_IDENTITY_PENDING :: 64

// An accepted key not yet committed. It becomes an event once the live store
// pins that key, and is dropped if the transaction is discarded and never
// retried.
Identity_Pending :: struct {
	change:          Socket_Identity_Change,
	address_storage: [128]u8,
	address_size:    int,
}

// require_pinned_identity means the application manages pins itself.
socket_identity_strict :: proc(socket: ^Socket) -> bool {
	return socket.config.strict_identity || socket.config.require_pinned_identity
}

socket_identity_owner :: proc(socket: ^Socket) -> ^Socket {
	return socket.identity_owner if socket.identity_owner != nil else socket
}

identity_change_make :: proc(
	jid: string,
	previous, current: [32]u8,
	announced, trusted: bool,
) -> Socket_Identity_Change {
	change := Socket_Identity_Change {
		previous  = previous,
		current   = current,
		announced = announced,
		trusted   = trusted,
	}

	change.jid_size = copy(change.jid_storage[:], jid)

	return change
}

// Record an accepted key whose transaction has not committed. The event is
// published by socket_identity_changes_settle after the commit that pins it.
socket_identity_change_stage :: proc(
	socket: ^Socket,
	jid, address: string,
	previous, current: [32]u8,
) {
	target := socket_identity_owner(socket)
	target.identity_change_count += 1

	for &pending in target.identity_pending {
		if pending.change.current == current &&
		   string(pending.address_storage[:pending.address_size]) == address {
			return
		}
	}

	pending := Identity_Pending {
		change = identity_change_make(jid, previous, current, false, true),
	}

	pending.address_size = copy(pending.address_storage[:], address)

	if len(target.identity_pending) >= MAX_IDENTITY_PENDING {
		ordered_remove(&target.identity_pending, 0)
	}

	if _, e := append(&target.identity_pending, pending); e != nil {
		log.warn("WhatsApp identity change event dropped:", e)
	}
}

// Publish staged changes whose key the live store now pins.
socket_identity_changes_settle :: proc(socket: ^Socket) {
	if socket == nil || socket.store == nil {
		return
	}

	for i := 0; i < len(socket.identity_pending); {
		pending := &socket.identity_pending[i]
		address := string(pending.address_storage[:pending.address_size])
		pin, pinned := state_store_get(socket.store, .Identity, address)

		if !pinned || !bytes.equal(pin, pending.change.current[:]) {
			i += 1
			continue
		}

		change := pending.change
		ordered_remove(&socket.identity_pending, i)
		socket_identity_change_publish(socket, change)
	}
}

// Queue an event for socket_read. A staged socket notes on the live one.
socket_identity_change_note :: proc(
	socket: ^Socket,
	jid: string,
	previous, current: [32]u8,
	announced, trusted: bool,
) {
	target := socket_identity_owner(socket)
	target.identity_change_count += 1
	socket_identity_change_publish(target, identity_change_make(jid, previous, current, announced, trusted))
}

socket_identity_change_publish :: proc(target: ^Socket, change: Socket_Identity_Change) {
	change := change
	log.warnf(
		"WhatsApp identity key changed for %s (announced %v, trusted %v)",
		socket_identity_change_jid(&change),
		change.announced,
		change.trusted,
	)

	// An application that never reads keeps only the newest changes.
	if len(target.identity_changes) >= MAX_IDENTITY_CHANGES {
		ordered_remove(&target.identity_changes, 0)
	}

	if _, e := append(&target.identity_changes, change); e != nil {
		log.warn("WhatsApp identity change event dropped:", e)
	}
}

// The Signal address a record belongs to: a session name without its
// archive suffix, or the sender of a sender key.
identity_record_address :: proc(kind: State_Record_Kind, name: string) -> (string, bool) {
	#partial switch kind {
	case .Identity:
		return name, true


	case .Session:
		if hash := strings.index_byte(name, '#'); hash >= 0 {
			return name[:hash], true
		}

		return name, true


	case .Sender_Key, .Sender_Key_Membership:
		if at := strings.index_byte(name, '|'); at >= 0 {
			return name[at + 1:], true
		}
	}

	return "", false
}

// Whether address is base ("user@domain") or one of its devices
// ("user:N@domain").
identity_address_of_user :: proc(address, base: string) -> bool {
	if address == base {
		return true
	}

	at := strings.index_byte(base, '@')
	if at <= 0 || !strings.has_prefix(address, base[:at]) || !strings.has_suffix(address, base[at:]) {
		return false
	}

	middle := address[at:len(address) - len(base) + at]
	if len(middle) < 2 || middle[0] != ':' {
		return false
	}

	for c in transmute([]u8)middle[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}

	return true
}

// Whether a group's stored recipient devices include address or, when
// whole_user is set, any device of it.
identity_membership_includes :: proc(
	store: ^State_Store,
	members, address: string,
	whole_user: bool,
) -> (
	bool,
	Socket_Error,
) {
	rest := members

	for device in strings.split_iterator(&rest, "\n") {
		// The group may list the device under its LID.
		member, address_error := socket_signal_address_store(store, device)
		if address_error.kind == .Allocation_Failed {
			return false, address_error
		}

		if address_error.kind != .None {
			continue
		}
		defer delete(member)

		if member == address || whole_user && identity_address_of_user(member, address) {
			return true, {}
		}
	}

	return false, {}
}

// Delete the sessions, sender keys and, when pins is set, identity pins that
// belong to address (exact) or, when whole_user is set, to any device of it.
// This account's sender key of a group they receive loses its membership, so
// the next send to the group makes a new key the old installation never had.
identity_records_delete :: proc(
	store: ^State_Store,
	address: string,
	whole_user, pins: bool,
) -> (
	removed: int,
	error: Socket_Error,
) {
	// Deleting reorders records: collect the names first.
	Victim :: struct {
		kind: State_Record_Kind,
		name: string,
	}

	victims := make([dynamic]Victim)
	defer {
		for victim in victims {
			delete(victim.name)
		}

		delete(victims)
	}

	for record in store.records {
		if record.kind == .Identity && !pins {
			continue
		}

		owner, owned := identity_record_address(record.kind, record.name)
		if !owned {
			continue
		}

		matched := owner == address if !whole_user else identity_address_of_user(owner, address)
		if !matched && record.kind == .Sender_Key_Membership {
			included, member_error := identity_membership_includes(
				store,
				cast(string)record.data,
				address,
				whole_user,
			)
			if member_error.kind != .None {
				return 0, member_error
			}

			matched = included
		}

		if !matched {
			continue
		}

		name, allocation := strings.clone(record.name)
		if allocation != nil {
			return 0, {kind = .Allocation_Failed, allocation = allocation}
		}

		if _, e := append(&victims, Victim{record.kind, name}); e != nil {
			delete(name)

			return 0, {kind = .Allocation_Failed, allocation = e}
		}
	}

	for victim in victims {
		if e := state_store_delete(store, victim.kind, victim.name); e.kind != .None {
			return 0, {kind = .State_Failed, state = e}
		}
	}

	return len(victims), {}
}

// Pin a new identity for one device and drop the sessions and sender keys made
// under the old one, in the caller's transaction.
socket_identity_replace_stage :: proc(
	store: ^State_Store,
	address: string,
	identity: [32]u8,
) -> Socket_Error {
	key := identity

	if _, e := identity_records_delete(store, address, false, false); e.kind != .None {
		return e
	}

	if e := state_store_set(store, .Identity, address, key[:]); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

// <notification type="encrypt" from="user@server"><identity/></notification>
// says the number registered again. Its old pins no longer name its devices.
socket_identity_notification :: proc(socket: ^Socket, node: Binary_Node) -> Socket_Error {
	kind, _ := node_attr(node, "type")
	if node.tag != "notification" || kind != "encrypt" {
		return {}
	}

	if _, found := pairing_node_child(node, "identity"); !found {
		return {}
	}

	from, _ := node_attr(node, "from")
	bare_storage: [MAX_BARE_JID_SIZE]u8
	bare, ok := jid_bare(bare_storage[:], from)
	if ok {
		bare = jid_legacy_domain_normalize(bare_storage[:], bare)
	}

	if !ok || !device_user_jid_valid(bare, false) {
		log.warn("WhatsApp identity notice from an unexpected sender ignored:", from)

		return {}
	}

	trusted := false

	if !socket_identity_strict(socket) {
		base, address_error := socket_signal_address(socket, bare)
		if address_error.kind != .None {
			return address_error
		}
		defer delete(base)

		candidate: State_Store
		defer state_store_clear(&candidate)

		if e := socket_store_clone(&candidate, socket.store); e.kind != .None {
			return e
		}

		removed, delete_error := identity_records_delete(&candidate, base, true, true)
		if delete_error.kind != .None {
			return delete_error
		}

		if removed > 0 {
			if e := socket_store_commit(socket, &candidate); e.kind != .None {
				return e
			}
		}

		trusted = true
	}

	if e := socket_privacy_token_reissue(socket, bare, time.to_unix_seconds(time.now()));
	   e.kind != .None {
		// A failed write closes the session and frees this notification.
		if socket.phase == .Failed || socket.phase == .Closed {
			return e
		}

		log.warn("WhatsApp privacy token not reissued after an identity change:", e.kind)
	}

	socket_identity_change_note(socket, bare, {}, {}, true, trusted)

	return {}
}
