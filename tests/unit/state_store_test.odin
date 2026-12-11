package whatsapp_test

import "core:bytes"
import "core:crypto/hash"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:os"
import test_fixtures "../fixtures/client"
import "core:strings"
import "core:testing"
import wa "shared:whatsapp"

@(test)
state_atomic_write_replaces_the_file_and_reports_a_missing_directory :: proc(t: ^testing.T) {
	directory, directory_error := os.make_directory_temp("", "wa-atomic-*", context.allocator)
	testing.expect(t, directory_error == nil)
	defer {
		os.remove_all(directory)
		delete(directory)
	}

	path := strings.concatenate({directory, "/state.bin"})

	defer delete(path)

	testing.expect_value(t, wa.state_atomic_write(path, transmute([]u8)string("one")).kind, wa.State_Error_Kind.None)
	testing.expect_value(t, wa.state_atomic_write(path, transmute([]u8)string("two!")).kind, wa.State_Error_Kind.None)
	data, read_error := os.read_entire_file(path, context.allocator)
	testing.expect(t, read_error == nil)
	defer delete(data)

	testing.expect_value(t, string(data), "two!")
	missing := strings.concatenate({directory, "/absent/state.bin"})

	defer delete(missing)

	testing.expect_value(t, wa.state_atomic_write(missing, transmute([]u8)string("x")).kind, wa.State_Error_Kind.Write_Failed)
}

@(test)
consumer_can_store_read_and_replace_session :: proc(t: ^testing.T) {
	identity: [32]u8
	identity[0] = 1
	store: wa.State_Store
	testing.expect(t, wa.state_store_init(&store, identity).kind == .None)
	defer wa.state_store_clear(&store)

	testing.expect(
		t,
		wa.state_store_set(&store, .Session, "example-session", []u8{1, 2, 3}).kind == .None,
	)
	value, found := wa.state_store_get(&store, .Session, "example-session")
	testing.expect(t, found && len(value) == 3 && value[0] == 1 && value[2] == 3)
	testing.expect(
		t,
		wa.state_store_set(&store, .Session, "example-session", []u8{4}).kind == .None,
	)
	value, found = wa.state_store_get(&store, .Session, "example-session")
	testing.expect(t, found && len(value) == 1 && value[0] == 4)
}

@(test)
post_rename_directory_failure_requires_reloading_replaced_state :: proc(t: ^testing.T) {
	f := test_fixtures.negative_ack_fixture()
	defer test_fixtures.negative_ack_destroy(f)

	next: wa.State_Store
	defer wa.state_store_clear(&next)

	assert(wa.socket_store_clone(&next, &f.store).kind == .None)
	assert(wa.state_store_set(&next, .Session, "new-session", []u8{42}).kind == .None)
	// Allow replacement in this directory but deny opening it for fsync.
	assert(os.chmod(f.directory, {.Write_User, .Execute_User}) == nil)
	defer os.chmod(f.directory, {.Read_User, .Write_User, .Execute_User})

	if directory, err := os.open(f.directory); err == nil {
		os.close(directory)
		// Privileged test users can bypass directory permissions.
		return
	}

	err := wa.socket_store_commit(&f.socket, &next)
	testing.expect(t, err.kind == .State_Failed && err.state.kind == .Directory_Flush_Failed)
	testing.expect(t, f.store.requires_reload && f.socket.phase == .Failed)
	testing.expect_value(t, wa.state_store_save(&f.store, f.path).kind, .Directory_Flush_Failed)
	identity := f.store.identity
	testing.expect_value(t, wa.state_store_load(&f.store, f.path, identity).kind, .Directory_Flush_Failed)
	testing.expect(t, f.store.requires_reload)
	assert(os.chmod(f.directory, {.Read_User, .Write_User, .Execute_User}) == nil)
	assert(wa.state_store_load(&f.store, f.path, identity).kind == .None)
	value, found := wa.state_store_get(&f.store, .Session, "new-session")
	testing.expect(t, !f.store.requires_reload && found && len(value) == 1 && value[0] == 42)
}

@(test)
rollback_export_preserves_session_and_queue_with_legacy_contact_fields :: proc(t: ^testing.T) {
	dir, err := os.make_directory_temp("", "owa-rollback-*", context.allocator)
	if !testing.expect(t, err == nil) {return}
	defer {os.remove_all(dir); delete(dir)}

	path := strings.concatenate({dir, "/export.bin"})

	defer delete(path)

	store, old: wa.State_Store
	defer wa.state_store_clear(&store)

	defer wa.state_store_clear(&old)

	assert(wa.state_store_init(&store, [32]u8{0=1}).kind == .None)
	cursor: [136]u8
	cursor[7] = 5
	stamp := [9]u8{7 = 13, 8 = 1}

	for r in ([]wa.State_Record{
		{.Session, "device", []u8{42}}, {.Outbound_Message, "id", []u8{15}},
		{.Pending_Profile_History, "history", []u8{2}},
		{.Chat_History_Cursor, "123@lid", []u8{0,0,0,0,0,0,0,9,0,'m'}},
		{.Contact_Name, "123@lid", transmute([]u8)string("Test\x00\x00")},
		{.Contact_Sync_State, "contacts-cursor", cursor[:]},
		{.Contact_Sync_State, "server-version", cursor[:8]},
		{.Contact_Sync_State, "ready", []u8{1}},
		{.Processed_Message, "history", stamp[:]},
	}) {assert(wa.state_store_set(&store, r.kind, r.name, r.data).kind == .None)}

	_, dirty := wa.state_store_export_v0_2(&store, path)
	testing.expect_value(t, dirty.kind, .Invalid_State)
	original := strings.concatenate({dir, "/original.bin"})

	defer delete(original)

	assert(wa.state_store_save(&store, original).kind == .None)
	_, overwrite := wa.state_store_export_v0_2(&store, original)
	testing.expect_value(t, overwrite.kind, .Rename_Failed)
	count, exported := wa.state_store_export_v0_2(&store, path)
	testing.expect(t, count == 1 && exported.kind == .None)
	assert(wa.state_store_load(&old, path, store.identity).kind == .None)
	for r in old.records {
		testing.expect(t, r.kind <= .Contact_Sync_State)
		if r.kind == .Contact_Sync_State {
			testing.expect(t, r.name == "cursor" || r.name == "required-version" || r.name == "ready")
		}
	}

	for r in store.records {
		if r.kind == .Pending_Profile_History || r.kind == .Chat_History_Cursor {continue}

		key, data := r.name, r.data
		if key == "contacts-cursor" {key = "cursor"}

		if key == "server-version" {key = "required-version"}

		if r.kind == .Processed_Message {data = data[:8]}

		actual, found := wa.state_store_get(&old, r.kind, key)
		testing.expect(t, found && string(actual) == string(data))
	}

	_, present := wa.state_store_get(&store, .Pending_Profile_History, "history")
	testing.expect(t, present)
}

// The persisted format written out by hand. Nothing here reads the library's
// tag values, so a renumbered kind or status changes the comparison.
Format_Record :: struct {
	tag:  u8,
	name: string,
	data: []u8,
}

format_cursor := [136]u8{7 = 5}

format_key := [32]u8{0 = 14, 31 = 41}

FORMAT_INDEX_NAME :: "abababababababababababababababababababababababababababababababab"

// One valid record for each of the 21 tags, in tag order.
format_records := [22]Format_Record {
	{0, "device", {42}},
	{1, "group", {1}},
	{2, "peer", {2}},
	{3, "123", {3}},
	{4, "7", {4}},
	{5, "out", {5}},
	{6, "receipt", {0, 0, 0, 0, 0, 0, 0, 13, 1}},
	{7, "in", {7}},
	{8, "member", {8}},
	{9, "content", {9}},
	{10, "retry", {10}},
	{11, "captured", {11}},
	{12, "123@lid", {'T', 'e', 's', 't', 0, 0}},
	{13, "123@lid", {'P', 'r', 'o'}},
	{14, "ab", format_key[:]},
	{15, FORMAT_INDEX_NAME, format_key[:]},
	{16, "contacts-cursor", format_cursor[:]},
	{17, "history", {2}},
	{18, "123@lid", {0, 0, 0, 0, 0, 0, 0, 9, 0, 'm'}},
	{19, "123@lid|m", {0, 0, 0, 0, 0, 0, 0, 9, 1}},
	{20, "s:123@lid", {0, 0, 0, 0, 0, 0, 0, 9}},
	{21, "123@lid", {0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 8, 't'}},
}

format_image :: proc(
	identity: [32]u8,
	revision: u64,
	records: []Format_Record,
	version: u16 = 1,
) -> [dynamic]u8 {
	image: [dynamic]u8
	identity := identity
	word: [8]u8
	append(&image, "ODWSTATE")
	endian.unchecked_put_u16be(word[:2], version)
	append(&image, ..word[:2])
	append(&image, ..identity[:])
	endian.unchecked_put_u64be(word[:], revision)
	append(&image, ..word[:])
	endian.unchecked_put_u32be(word[:4], u32(len(records)))
	append(&image, ..word[:4])

	for record in records {
		append(&image, record.tag)
		endian.unchecked_put_u16be(word[:2], u16(len(record.name)))
		append(&image, ..word[:2])
		endian.unchecked_put_u32be(word[:4], u32(len(record.data)))
		append(&image, ..word[:4])
		append(&image, record.name)
		append(&image, ..record.data)
	}

	digest: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, image[:], digest[:])
	append(&image, ..digest[:])

	return image
}

format_store :: proc(store: ^wa.State_Store, records: []Format_Record) {
	assert(wa.state_store_init(store, [32]u8{0 = 1}).kind == .None)

	for record in records {
		kind := cast(wa.State_Record_Kind)record.tag
		assert(wa.state_store_set(store, kind, record.name, record.data).kind == .None)
	}
}

@(test)
saved_record_tags_match_the_reviewed_format_table :: proc(t: ^testing.T) {
	Row :: struct {
		kind:        wa.State_Record_Kind,
		disposition: wa.State_V0_2_Disposition,
	}

	// Index is the on-disk tag. A new kind appends a row and a v0.2 decision.
	reviewed := [22]Row {
		{.Session, .Preserve},
		{.Sender_Key, .Preserve},
		{.Identity, .Preserve},
		{.LID_Mapping, .Preserve},
		{.Consumed_Prekey, .Preserve},
		{.Outbound_Message, .Preserve},
		{.Processed_Message, .Translate},
		{.Inbox_Message, .Preserve},
		{.Sender_Key_Membership, .Preserve},
		{.Outbound_Content, .Preserve},
		{.Retry_Count, .Preserve},
		{.Captured_Message, .Preserve},
		{.Contact_Name, .Preserve},
		{.Contact_Profile, .Preserve},
		{.Contact_Sync_Key, .Preserve},
		{.Contact_Index_MAC, .Preserve},
		{.Contact_Sync_State, .Translate},
		{.Pending_Profile_History, .Omit},
		{.Chat_History_Cursor, .Omit},
		{.Private_Audio, .Omit},
		{.Peer_Activity, .Omit},
		{.Privacy_Token, .Omit},
	}

	dispositions := wa.STATE_RECORD_V0_2_DISPOSITIONS
	testing.expect_value(t, len(wa.State_Record_Kind), len(reviewed))

	for row, tag in reviewed {
		testing.expect_value(t, int(row.kind), tag)
		testing.expect_value(t, dispositions[row.kind], row.disposition)
	}

	store, reopened: wa.State_Store
	defer wa.state_store_clear(&store)

	defer wa.state_store_clear(&reopened)

	format_store(&store, format_records[:])
	expected := format_image(store.identity, 23, format_records[:])
	defer delete(expected)

	actual := make([]u8, len(expected))
	defer delete(actual)

	size, encoded := wa.state_store_encode(actual, &store)
	testing.expect(t, encoded.kind == .None && size == len(expected))
	testing.expect(t, bytes.equal(actual, expected[:]), "saved bytes differ from the hand-built image")
	assert(wa.state_store_decode(&reopened, expected[:], store.identity).kind == .None)
	testing.expect_value(t, len(reopened.records), len(reviewed))

	for record in format_records {
		data, found := wa.state_store_get(&reopened, reviewed[record.tag].kind, record.name)
		testing.expect(t, found && bytes.equal(data, record.data))
	}
}

@(test)
saved_state_rejects_unknown_tags_and_other_format_versions :: proc(t: ^testing.T) {
	identity := [32]u8{0 = 1}

	for tag in ([]u8{22, 23, 255}) {
		image := format_image(identity, 2, {{tag, "future", {1}}})
		defer delete(image)

		store: wa.State_Store
		defer wa.state_store_clear(&store)

		testing.expect_value(t, wa.state_store_decode(&store, image[:], identity).kind, .Invalid_Record)
		testing.expect(t, !store.initialized)
	}

	for version in ([]u16{0, 1, 2}) {
		image := format_image(identity, 2, format_records[:1], version)
		defer delete(image)

		store: wa.State_Store
		defer wa.state_store_clear(&store)

		expected: wa.State_Error_Kind = .None if version == 1 else .Invalid_Format
		testing.expect_value(t, wa.state_store_decode(&store, image[:], identity).kind, expected)
	}

	// The exporter guards its own lookup against a tag that bypassed decoding.
	store: wa.State_Store
	defer wa.state_store_clear(&store)

	format_store(&store, format_records[:1])
	store.durable_revision = store.revision
	store.records[0].kind = cast(wa.State_Record_Kind)22
	_, unknown := wa.state_store_export_v0_2(&store, "unused")
	testing.expect_value(t, unknown.kind, .Invalid_Record)
}

@(test)
rollback_export_applies_every_reviewed_disposition :: proc(t: ^testing.T) {
	dir, err := os.make_directory_temp("", "owa-dispositions-*", context.allocator)
	if !testing.expect(t, err == nil) {return}
	defer {os.remove_all(dir); delete(dir)}

	original := strings.concatenate({dir, "/original.bin"})

	defer delete(original)

	path := strings.concatenate({dir, "/export.bin"})

	defer delete(path)

	store, old: wa.State_Store
	defer wa.state_store_clear(&store)

	defer wa.state_store_clear(&old)

	format_store(&store, format_records[:])

	for record in ([]Format_Record {
		{6, "plain", {0, 0, 0, 0, 0, 0, 0, 12}},
		{16, "server-version", format_cursor[:8]},
		{16, "contacts-key-id", {1}},
		{16, "ready", {1}},
		{17, "second-history", {2}},
	}) {
		kind := cast(wa.State_Record_Kind)record.tag
		assert(wa.state_store_set(&store, kind, record.name, record.data).kind == .None)
	}

	assert(wa.state_store_save(&store, original).kind == .None)
	before, before_error := os.read_entire_file(original, context.allocator)
	assert(before_error == nil)
	defer delete(before)

	_, overwrite := wa.state_store_export_v0_2(&store, original)
	testing.expect_value(t, overwrite.kind, .Rename_Failed)
	deferred, exported := wa.state_store_export_v0_2(&store, path)
	testing.expect_value(t, exported.kind, .None)
	// Only omitted profile-history references are counted.
	testing.expect_value(t, deferred, 2)
	testing.expect_value(t, len(store.records), 27)
	after, after_error := os.read_entire_file(original, context.allocator)
	assert(after_error == nil)
	defer delete(after)

	testing.expect(t, bytes.equal(before, after), "export changed the original snapshot")

	expected := [20]Format_Record {
		{0, "device", {42}},
		{1, "group", {1}},
		{2, "peer", {2}},
		{3, "123", {3}},
		{4, "7", {4}},
		{5, "out", {5}},
		{6, "receipt", {0, 0, 0, 0, 0, 0, 0, 13}},
		{6, "plain", {0, 0, 0, 0, 0, 0, 0, 12}},
		{7, "in", {7}},
		{8, "member", {8}},
		{9, "content", {9}},
		{10, "retry", {10}},
		{11, "captured", {11}},
		{12, "123@lid", {'T', 'e', 's', 't', 0, 0}},
		{13, "123@lid", {'P', 'r', 'o'}},
		{14, "ab", format_key[:]},
		{15, FORMAT_INDEX_NAME, format_key[:]},
		{16, "cursor", format_cursor[:]},
		{16, "required-version", format_cursor[:8]},
		{16, "ready", {1}},
	}

	assert(wa.state_store_load(&old, path, store.identity).kind == .None)
	testing.expect_value(t, len(old.records), len(expected))

	for record in expected {
		data, found := wa.state_store_get(&old, cast(wa.State_Record_Kind)record.tag, record.name)
		testing.expect(t, found && bytes.equal(data, record.data), record.name)
	}
}

@(test)
clone_shares_payloads_until_either_store_changes_a_record :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)

	allocator := mem.tracking_allocator(&tracker)
	payload := make([]u8, 256 << 10)
	defer delete(payload)

	store, candidate: wa.State_Store
	assert(wa.state_store_init(&store, [32]u8{0 = 1}, allocator).kind == .None)

	for index in 0 ..< 8 {
		payload[0] = u8(index)
		name := fmt.tprintf("session-%d", index)
		assert(wa.state_store_set(&store, .Session, name, payload).kind == .None)
	}

	before := tracker.current_memory_allocated
	assert(wa.state_store_clone(&candidate, &store, allocator).kind == .None)
	// Eight 256 KiB payloads are shared. The clone owns only its two arrays.
	testing.expect(t, tracker.current_memory_allocated - before < 4096)

	payload[0] = 99
	assert(wa.state_store_set(&candidate, .Session, "session-3", payload[:16]).kind == .None)
	assert(wa.state_store_delete(&candidate, .Session, "session-5").kind == .None)
	assert(wa.state_store_delete(&store, .Session, "session-0").kind == .None)
	original, found := wa.state_store_get(&store, .Session, "session-3")
	testing.expect(t, found && len(original) == len(payload) && original[0] == 3)
	changed, changed_found := wa.state_store_get(&candidate, .Session, "session-3")
	testing.expect(t, changed_found && len(changed) == 16 && changed[0] == 99)
	_, deleted := wa.state_store_get(&candidate, .Session, "session-5")
	_, kept := wa.state_store_get(&store, .Session, "session-5")
	testing.expect(t, !deleted && kept)

	// The clone keeps every shared payload alive after the source is gone.
	wa.state_store_clear(&store)

	for index in ([]int{0, 1, 2, 4, 6, 7}) {
		data, present := wa.state_store_get(&candidate, .Session, fmt.tprintf("session-%d", index))
		testing.expect(t, present && len(data) == len(payload) && data[0] == u8(index))
	}

	wa.state_store_clear(&candidate)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	testing.expect_value(t, len(tracker.bad_free_array), 0)
}

@(test)
clone_with_another_allocator_copies_every_record :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)

	store, copied: wa.State_Store
	format_store(&store, format_records[:])
	assert(wa.state_store_clone(&copied, &store, mem.tracking_allocator(&tracker)).kind == .None)
	wa.state_store_clear(&store)

	for record in format_records {
		data, found := wa.state_store_get(&copied, cast(wa.State_Record_Kind)record.tag, record.name)
		testing.expect(t, found && bytes.equal(data, record.data))
	}

	wa.state_store_clear(&copied)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
}

@(test)
lookups_follow_inserts_updates_and_deletes_in_any_order :: proc(t: ^testing.T) {
	store: wa.State_Store
	defer wa.state_store_clear(&store)

	assert(wa.state_store_init(&store, [32]u8{0 = 1}).kind == .None)
	present: [200]bool

	// A fixed multiplicative walk visits every key in a scattered order.
	for step in 0 ..< 600 {
		key := (step * 73 + 11) % len(present)
		kind := wa.State_Record_Kind.Session if key % 2 == 0 else wa.State_Record_Kind.Identity
		name := fmt.tprintf("key-%d", key)

		if step % 3 == 2 {
			assert(wa.state_store_delete(&store, kind, name).kind == .None)
			present[key] = false
		} else {
			assert(wa.state_store_set(&store, kind, name, []u8{u8(key), u8(step)}).kind == .None)
			present[key] = true
		}
	}

	count := 0

	for expected, key in present {
		kind := wa.State_Record_Kind.Session if key % 2 == 0 else wa.State_Record_Kind.Identity
		other := wa.State_Record_Kind.Identity if key % 2 == 0 else wa.State_Record_Kind.Session
		data, found := wa.state_store_get(&store, kind, fmt.tprintf("key-%d", key))
		testing.expect_value(t, found, expected)
		testing.expect(t, !found || data[0] == u8(key))
		_, wrong_kind := wa.state_store_get(&store, other, fmt.tprintf("key-%d", key))
		testing.expect(t, !wrong_kind)
		count += 1 if expected else 0
	}

	testing.expect_value(t, len(store.records), count)
	sessions := wa.state_store_kind_positions(&store, .Session)

	for position, at in sessions {
		testing.expect_value(t, store.records[position].kind, wa.State_Record_Kind.Session)
		testing.expect(t, at == 0 || store.records[sessions[at - 1]].name < store.records[position].name)
	}

	duplicate := format_image(store.identity, 2, {{0, "same", {1}}, {1, "other", {2}}, {0, "same", {3}}})
	defer delete(duplicate)

	reopened: wa.State_Store
	defer wa.state_store_clear(&reopened)

	testing.expect_value(t, wa.state_store_decode(&reopened, duplicate[:], store.identity).kind, .Invalid_Format)
}

@(test)
streamed_save_writes_the_encoded_bytes_and_honors_the_size_limit :: proc(t: ^testing.T) {
	dir, err := os.make_directory_temp("", "owa-limit-*", context.allocator)
	if !testing.expect(t, err == nil) {return}
	defer {os.remove_all(dir); delete(dir)}

	path := strings.concatenate({dir, "/state.bin"})

	defer delete(path)

	identity := [32]u8{0 = 1}
	payload: [20000]u8

	for &b, i in payload {
		b = u8(i * 7)
	}

	store, reopened: wa.State_Store
	defer wa.state_store_clear(&store)

	defer wa.state_store_clear(&reopened)

	limit := 70000
	assert(wa.state_store_init(&store, identity, size_limit = limit).kind == .None)

	// Three records span several write buffers.
	for name in ([]string{"a", "b", "c"}) {
		assert(wa.state_store_set(&store, .Session, name, payload[:]).kind == .None)
	}

	testing.expect_value(t, wa.state_store_set(&store, .Session, "d", payload[:]).kind, .Limit_Exceeded)
	testing.expect_value(t, len(store.records), 3)
	expected := make([]u8, limit)
	defer delete(expected)

	size, encoded := wa.state_store_encode(expected, &store)
	assert(encoded.kind == .None)
	assert(wa.state_store_save(&store, path).kind == .None)
	saved, read_error := os.read_entire_file(path, context.allocator)
	assert(read_error == nil)
	defer delete(saved)

	testing.expect(t, bytes.equal(saved, expected[:size]), "the saved file differs from the encoded snapshot")
	testing.expect_value(t, wa.state_store_load(&reopened, path, identity, size_limit = size - 1).kind, .Limit_Exceeded)
	testing.expect(t, !reopened.initialized)
	assert(wa.state_store_load(&reopened, path, identity, size_limit = limit).kind == .None)
	// A reload keeps the limit the store was opened with.
	assert(wa.state_store_load(&reopened, path, identity).kind == .None)
	testing.expect_value(t, reopened.size_limit, limit)
	testing.expect_value(t, wa.state_store_set(&reopened, .Session, "d", payload[:]).kind, .Limit_Exceeded)
	assert(wa.state_store_delete(&reopened, .Session, "a").kind == .None)
	testing.expect_value(t, wa.state_store_set(&reopened, .Session, "d", payload[:]).kind, .None)

	// Without a limit the default applies and the same insert fits.
	wa.state_store_clear(&reopened)
	assert(wa.state_store_load(&reopened, path, identity).kind == .None)
	testing.expect_value(t, reopened.size_limit, 0)
	testing.expect_value(t, wa.state_store_set(&reopened, .Session, "d", payload[:]).kind, .None)
}
