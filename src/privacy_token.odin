package whatsapp

import "core:encoding/endian"
import "core:fmt"
import "core:log"
import "core:strconv"
import "core:strings"
import "core:time"

// Trusted-contact privacy tokens (tctoken). A contact's token, received in a
// privacy_token notification, rides on one-to-one messages to that contact.
// The server can refuse a one-to-one message without one with ack error 463,
// in particular when a restricted account starts a chat. After a send, this
// account issues its own token to the contact once per seven-day bucket.
// whatsmeow (tctoken.go) and Baileys (tc-token-utils.ts) do the same.

// AB props tctoken_duration and tctoken_num_buckets: tokens live for four
// rolling seven-day buckets.
PRIVACY_TOKEN_BUCKET :: 604_800
PRIVACY_TOKEN_BUCKETS :: 4
MAX_PRIVACY_TOKEN_SIZE :: 256

// The record holds the token's time, the time this account last issued its
// own token to the contact, and the token. A record with no token only
// remembers the issuance.
Privacy_Token :: struct {
	timestamp, sender_timestamp: i64,
	token:                       []u8, // Borrows the record bytes.
}

privacy_token_decode :: proc(data: []u8) -> (Privacy_Token, bool) {
	if len(data) < 16 || len(data) > 16 + MAX_PRIVACY_TOKEN_SIZE {
		return {}, false
	}

	return {
			timestamp = cast(i64)endian.unchecked_get_u64be(data[0:]),
			sender_timestamp = cast(i64)endian.unchecked_get_u64be(data[8:]),
			token = data[16:],
		},
		true
}

privacy_token_encode :: proc(dst: []u8, record: Privacy_Token) -> ([]u8, bool) {
	if len(record.token) > MAX_PRIVACY_TOKEN_SIZE || len(dst) < 16 + len(record.token) {
		return nil, false
	}

	endian.unchecked_put_u64be(dst[0:], cast(u64)record.timestamp)
	endian.unchecked_put_u64be(dst[8:], cast(u64)record.sender_timestamp)
	n := 16 + copy(dst[16:], record.token)
	return dst[:n], true
}

// Tokens older than the first of the current four buckets have expired.
privacy_token_cutoff :: proc(now: i64) -> i64 {
	return (now / PRIVACY_TOKEN_BUCKET - (PRIVACY_TOKEN_BUCKETS - 1)) * PRIVACY_TOKEN_BUCKET
}

// A user or LID chat, other than the PSA account and bots.
privacy_token_chat_eligible :: proc(bare: string) -> bool {
	if !device_user_jid_valid(bare, false) {
		return false
	}

	user := bare[:strings.index_byte(bare, '@')]
	if !strings.has_suffix(bare, "@s.whatsapp.net") {
		return true
	}

	if user == "0" {
		return false
	}

	// whatsmeow's bot pattern: ^1313555\d{4}$ and ^131655500\d{2}$.
	bot := len(user) == 11 && strings.has_prefix(user, "1313555")
	bot ||= len(user) == 11 && strings.has_prefix(user, "131655500")
	return !bot
}

// Tokens are kept under the contact's LID when it is known, as both upstreams
// do, so a PN and a LID chat share one token.
privacy_token_storage_jid :: proc(store: ^State_Store, buffer: []u8, jid: string) -> (string, bool) {
	bare, ok := jid_bare(buffer, jid)
	if !ok {
		return "", false
	}

	bare = jid_legacy_domain_normalize(buffer, bare)
	if !strings.has_suffix(bare, "@s.whatsapp.net") {
		return bare, true
	}

	key_storage: [MAX_BARE_JID_SIZE + 3]u8
	key := fmt.bprintf(key_storage[:], "pn:%s", bare)
	if lid, found := state_store_get(store, .LID_Mapping, key); found && len(lid) <= len(buffer) {
		n := copy(buffer, lid)
		if device_user_jid_valid(cast(string)buffer[:n], false) {
			return cast(string)buffer[:n], true
		}
	}

	return bare, true
}

// The contact's unexpired token, borrowed from the store, or nil.
privacy_token_for_send :: proc(store: ^State_Store, chat: string, now: i64) -> []u8 {
	buffer: [MAX_BARE_JID_SIZE]u8
	name, ok := privacy_token_storage_jid(store, buffer[:], chat)
	if !ok || !privacy_token_chat_eligible(name) {
		return nil
	}

	data, found := state_store_get(store, .Privacy_Token, name)
	if !found {
		return nil
	}

	record, valid := privacy_token_decode(data)
	if !valid || len(record.token) == 0 || record.timestamp < privacy_token_cutoff(now) {
		return nil
	}

	return record.token
}

// Store the trusted_contact tokens of a privacy_token notification under the
// sender's LID. The issuance time already recorded for the contact is kept.
socket_privacy_token_notification :: proc(socket: ^Socket, node: Binary_Node) -> Socket_Error {
	kind, _ := node_attr(node, "type")
	if node.tag != "notification" || kind != "privacy_token" {
		return {}
	}

	tokens, found := pairing_node_child(node, "tokens")
	from, _ := node_attr(node, "from")
	sender_lid, has_lid := node_attr(node, "sender_lid")
	children: []Binary_Node
	listed := false
	if found {
		children, listed = tokens.content.([]Binary_Node)
	}

	if !listed {
		return {}
	}

	buffer: [MAX_BARE_JID_SIZE]u8
	sender := sender_lid if has_lid && device_user_jid_valid(sender_lid, true) else from
	name, ok := privacy_token_storage_jid(socket.store, buffer[:], sender)
	if !ok || !privacy_token_chat_eligible(name) {
		return {}
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	changed := false
	for child in children {
		token_type, _ := node_attr(child, "type")
		token, binary := child.content.([]u8)
		stamp, _ := node_attr(child, "t")
		seconds, parsed := strconv.parse_i64(stamp, 10)
		if child.tag != "token" ||
		   token_type != "trusted_contact" ||
		   !binary ||
		   len(token) == 0 ||
		   len(token) > MAX_PRIVACY_TOKEN_SIZE ||
		   !parsed ||
		   seconds <= 0 {
			continue
		}

		if !changed {
			if e := socket_store_clone(&candidate, socket.store); e.kind != .None {
				return e
			}
		}

		record := Privacy_Token {
			timestamp = seconds,
			token     = token,
		}

		if old, have := state_store_get(&candidate, .Privacy_Token, name); have {
			if previous, valid := privacy_token_decode(old); valid {
				if len(previous.token) > 0 && previous.timestamp > seconds {
					continue
				}

				record.sender_timestamp = previous.sender_timestamp
			}
		}

		storage: [16 + MAX_PRIVACY_TOKEN_SIZE]u8
		encoded, _ := privacy_token_encode(storage[:], record)
		if e := state_store_set(&candidate, .Privacy_Token, name, encoded); e.kind != .None {
			return {kind = .State_Failed, state = e}
		}

		changed = true
	}

	if !changed {
		return {}
	}

	return socket_store_commit(socket, &candidate)
}

// After a one-to-one send, give the contact this account's token once per
// bucket. The request is not awaited: a failure only delays the next token.
socket_privacy_token_issue :: proc(socket: ^Socket, chat: string, now: i64) -> Socket_Error {
	buffer: [MAX_BARE_JID_SIZE]u8
	name, ok := privacy_token_storage_jid(socket.store, buffer[:], chat)
	if !ok || !privacy_token_chat_eligible(name) {
		return {}
	}

	record: Privacy_Token
	if data, found := state_store_get(socket.store, .Privacy_Token, name); found {
		record, _ = privacy_token_decode(data)
	}

	if record.sender_timestamp > 0 && now / PRIVACY_TOKEN_BUCKET <= record.sender_timestamp / PRIVACY_TOKEN_BUCKET {
		return {}
	}

	if e := socket_privacy_token_write(socket, chat, now); e.kind != .None {
		return e
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	if e := socket_store_clone(&candidate, socket.store); e.kind != .None {
		return e
	}

	record.sender_timestamp = now
	storage: [16 + MAX_PRIVACY_TOKEN_SIZE]u8
	data, _ := privacy_token_encode(storage[:], record)
	if e := state_store_set(&candidate, .Privacy_Token, name, data); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return socket_store_commit(socket, &candidate)
}

// Send this account's token to the contact, issued at timestamp.
socket_privacy_token_write :: proc(socket: ^Socket, chat: string, timestamp: i64) -> Socket_Error {
	target_storage: [MAX_BARE_JID_SIZE]u8
	target, _ := jid_bare(target_storage[:], chat)
	target = jid_legacy_domain_normalize(target_storage[:], target)
	stamp_storage: [24]u8
	stamp := fmt.bprintf(stamp_storage[:], "%d", timestamp)
	id_storage: [64]u8
	id := socket_next_iq_id(socket, id_storage[:])
	token_attrs := [3]Binary_Node_Attribute{{"jid", target}, {"t", stamp}, {"type", "trusted_contact"}}
	token := [1]Binary_Node{{tag = "token", attrs = token_attrs[:]}}
	tokens := [1]Binary_Node{{tag = "tokens", content = token[:]}}
	attrs := [4]Binary_Node_Attribute {
		{"id", id},
		{"xmlns", "privacy"},
		{"type", "set"},
		{"to", "s.whatsapp.net"},
	}

	wire: [512]u8
	size, encoded := binary_node_encode(wire[:], {tag = "iq", attrs = attrs[:], content = tokens[:]})
	if encoded.kind != .None {
		return {kind = .Binary_Failed, binary = encoded}
	}

	if e := socket_write(socket, wire[:size]); e.kind != .None {
		return e
	}

	return {}
}

// After the contact registers again, give it the token already issued in the
// current window, as whatsmeow does. A token never issued, or one past the
// cutoff, waits for the next send.
socket_privacy_token_reissue :: proc(socket: ^Socket, chat: string, now: i64) -> Socket_Error {
	buffer: [MAX_BARE_JID_SIZE]u8
	name, ok := privacy_token_storage_jid(socket.store, buffer[:], chat)
	if !ok || !privacy_token_chat_eligible(name) {
		return {}
	}

	data, found := state_store_get(socket.store, .Privacy_Token, name)
	if !found {
		return {}
	}

	record, valid := privacy_token_decode(data)
	if !valid || record.sender_timestamp <= 0 || record.sender_timestamp < privacy_token_cutoff(now) {
		return {}
	}

	return socket_privacy_token_write(socket, chat, record.sender_timestamp)
}

// Sends call this after a successful write. A failure is logged, not
// returned: the message itself was sent.
socket_privacy_token_after_send :: proc(socket: ^Socket, chat: string) {
	if e := socket_privacy_token_issue(socket, chat, time.to_unix_seconds(time.now())); e.kind != .None {
		log.warn("WhatsApp privacy token not issued:", e.kind)
	}
}

// Append the contact's unexpired token as a <tctoken> child when there is
// room. Returns the new child count.
privacy_token_append :: proc(store: ^State_Store, chat: string, children: []Binary_Node, count: int) -> int {
	if count >= len(children) {
		return count
	}

	token := privacy_token_for_send(store, chat, time.to_unix_seconds(time.now()))
	if token == nil {
		return count
	}

	children[count] = {
		tag     = "tctoken",
		content = token,
	}

	return count + 1
}

// Whether a JID names this account, under its phone number or its LID.
// Messages to this account's own devices carry no token.
socket_own_user :: proc(socket: ^Socket, jid: string) -> bool {
	bare_storage, own_storage: [MAX_BARE_JID_SIZE]u8
	bare, ok := jid_bare(bare_storage[:], jid)
	if !ok {
		return false
	}

	bare = jid_legacy_domain_normalize(bare_storage[:], bare)
	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	if own, own_ok := jid_bare(own_storage[:], me); own_ok && own == bare {
		return true
	}

	lid, have_lid := state_store_get(socket.store, .LID_Mapping, "self")
	if !have_lid {
		return false
	}

	own_lid, lid_ok := jid_bare(own_storage[:], cast(string)lid)
	return lid_ok && own_lid == bare
}
