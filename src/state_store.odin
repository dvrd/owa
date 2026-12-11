package whatsapp

import "base:intrinsics"
import "core:bytes"
import "core:crypto"
import "core:crypto/hash"
import "core:encoding/endian"
import "core:fmt"
import "core:io"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strings"

MAX_STATE_RECORDS :: 65536
MAX_STATE_RECORD_SIZE :: 1 << 20
MAX_STATE_STORE_SIZE :: 64 << 20
STATE_STORE_MAGIC :: cast(string)"ODWSTATE"

// These values are the one-byte record tags in saved snapshots. Never renumber
// or reuse one. A new kind takes the next unused value and needs an entry in
// STATE_RECORD_V0_2_DISPOSITIONS.
State_Record_Kind :: enum u8 {
	Session                 = 0,
	Sender_Key              = 1,
	Identity                = 2,
	LID_Mapping             = 3,
	Consumed_Prekey         = 4,
	Outbound_Message        = 5,
	Processed_Message       = 6,
	Inbox_Message           = 7,
	Sender_Key_Membership   = 8,
	Outbound_Content        = 9,
	Retry_Count             = 10,
	Captured_Message        = 11,
	Contact_Name            = 12,
	Contact_Profile         = 13,
	Contact_Sync_Key        = 14,
	Contact_Index_MAC       = 15,
	Contact_Sync_State      = 16,
	Pending_Profile_History = 17,
	Chat_History_Cursor     = 18,
	Private_Audio           = 19,
	Peer_Activity           = 20,
	Privacy_Token           = 21,
}

// What state_store_export_v0_2 does with each record kind.
State_V0_2_Disposition :: enum {
	// Copied with the same tag, name and bytes.
	Preserve,
	// Rewritten to the name or payload the older readers expect.
	Translate,
	// Left out. The older readers reject or cannot use this kind.
	Omit,
}

// The literal must name every kind, so a new kind cannot compile without a
// reviewed downgrade decision.
STATE_RECORD_V0_2_DISPOSITIONS :: [State_Record_Kind]State_V0_2_Disposition {
	.Session                 = .Preserve,
	.Sender_Key              = .Preserve,
	.Identity                = .Preserve,
	.LID_Mapping             = .Preserve,
	.Consumed_Prekey         = .Preserve,
	.Outbound_Message        = .Preserve,
	.Processed_Message       = .Translate,
	.Inbox_Message           = .Preserve,
	.Sender_Key_Membership   = .Preserve,
	.Outbound_Content        = .Preserve,
	.Retry_Count             = .Preserve,
	.Captured_Message        = .Preserve,
	.Contact_Name            = .Preserve,
	.Contact_Profile         = .Preserve,
	.Contact_Sync_Key        = .Preserve,
	.Contact_Index_MAC       = .Preserve,
	.Contact_Sync_State      = .Translate,
	.Pending_Profile_History = .Omit,
	.Chat_History_Cursor     = .Omit,
	.Private_Audio           = .Omit,
	.Peer_Activity           = .Omit,
	.Privacy_Token           = .Omit,
}

State_Record :: struct {
	kind: State_Record_Kind,
	name: string,
	data: []u8,
}

State_Store :: struct {
	initialized:                bool,
	requires_reload:            bool,
	identity:                   [32]u8,
	// Read-only outside this file. Change records through the procedures below.
	records:                    [dynamic]State_Record,
	revision, durable_revision: u64,
	allocator:                  mem.Allocator,
	// Positions in records, ordered by kind and then name.
	order:                      [dynamic]u32,
	// Size of the snapshot that the current records encode to.
	encoded_size:               int,
	// Largest snapshot this store accepts. Zero selects MAX_STATE_STORE_SIZE.
	size_limit:                 int,
}

// A record's name and data live in one allocation behind this header. Clones
// made with the same allocator share the allocation and never change it.
@(private = "file")
State_Record_Block :: struct {
	references: int,
}

@(private = "file")
state_record_block :: proc(record: State_Record) -> ^State_Record_Block {
	assert(len(record.name) > 0)
	return cast(^State_Record_Block)(uintptr(raw_data(record.name)) - size_of(State_Record_Block))
}

@(private = "file")
state_record_make :: proc(
	kind: State_Record_Kind,
	name: string,
	data: []u8,
	allocator: mem.Allocator,
) -> (
	State_Record,
	mem.Allocator_Error,
) {
	size := size_of(State_Record_Block) + len(name) + len(data)
	memory, allocation := mem.alloc_bytes_non_zeroed(size, align_of(State_Record_Block), allocator)

	if allocation != nil {
		return {}, allocation
	}

	block := cast(^State_Record_Block)raw_data(memory)
	block.references = 1
	owned_name := memory[size_of(State_Record_Block):][:len(name)]
	owned_data := memory[size_of(State_Record_Block) + len(name):]
	copy(owned_name, name)
	copy(owned_data, data)

	return {kind, cast(string)owned_name, owned_data}, nil
}

@(private = "file")
state_record_retain :: proc(record: State_Record) {
	intrinsics.atomic_add(&state_record_block(record).references, 1)
}

// Drop one reference. The last holder erases the payload before freeing it.
@(private = "file")
state_record_release :: proc(record: State_Record, allocator: mem.Allocator) {
	block := state_record_block(record)

	if intrinsics.atomic_sub(&block.references, 1) != 1 {
		return
	}

	size := size_of(State_Record_Block) + len(record.name) + len(record.data)
	crypto.zero_explicit(block, size)
	mem.free_with_size(block, size, allocator)
}

state_store_size_limit :: proc(store: ^State_Store) -> int {
	return store.size_limit if store.size_limit > 0 else MAX_STATE_STORE_SIZE
}

@(private = "file")
state_record_encoded_size :: proc(record: State_Record) -> int {
	return 1 + 2 + 4 + len(record.name) + len(record.data)
}

@(private = "file")
state_record_key_compare :: proc(record: State_Record, kind: State_Record_Kind, name: string) -> int {
	if record.kind != kind {
		return -1 if cast(u8)record.kind < cast(u8)kind else 1
	}

	return strings.compare(record.name, name)
}

// Binary search of the sorted index. at is the index slot holding the record,
// or the slot where a new record with this key belongs.
@(private = "file")
state_store_search :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
) -> (
	at: int,
	found: bool,
) {
	low, high := 0, len(store.order)

	for low < high {
		middle := low + (high - low) / 2
		order := state_record_key_compare(store.records[store.order[middle]], kind, name)

		if order == 0 {
			return middle, true
		}

		if order < 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}

	return low, false
}

// Rebuild the index and the encoded size from the record array. Reports
// whether every key is unique.
state_store_reindex :: proc(store: ^State_Store) -> (unique: bool, error: mem.Allocator_Error) {
	resize(&store.order, len(store.records)) or_return
	store.encoded_size = STATE_STORE_HEADER_SIZE + 32

	for record, position in store.records {
		store.order[position] = cast(u32)position
		store.encoded_size += state_record_encoded_size(record)
	}

	slice.sort_by_with_data(store.order[:], proc(a, b: u32, data: rawptr) -> bool {
		records := (cast(^State_Store)data).records
		return state_record_key_compare(records[a], records[b].kind, records[b].name) < 0
	}, store)

	for at in 1 ..< len(store.order) {
		previous, current := store.records[store.order[at - 1]], store.records[store.order[at]]

		if previous.kind == current.kind && previous.name == current.name {
			return false, nil
		}
	}

	return true, nil
}

// The index positions of every record of one kind, in name order.
state_store_kind_positions :: proc(store: ^State_Store, kind: State_Record_Kind) -> []u32 {
	if store == nil || !store.initialized {
		return nil
	}

	first, _ := state_store_search(store, kind, "")
	last := first

	for last < len(store.order) && store.records[store.order[last]].kind == kind {
		last += 1
	}

	return store.order[first:last]
}

State_Error_Kind :: enum {
	None,
	Invalid_State,
	Invalid_Record,
	Identity_Mismatch,
	Revision_Exhausted,
	Limit_Exceeded,
	Allocation_Failed,
	Destination_Undersized,
	Invalid_Format,
	Checksum_Mismatch,
	Read_Failed,
	Write_Failed,
	Flush_Failed,
	Rename_Failed,
	Directory_Flush_Failed,
}

State_Error :: struct {
	kind:       State_Error_Kind,
	io:         os.Error,
	allocation: mem.Allocator_Error,
}

state_store_init :: proc(
	store: ^State_Store,
	identity: [32]u8,
	allocator := context.allocator,
	size_limit := 0,
) -> State_Error {
	if store == nil || store.initialized || size_limit < 0 {
		return {kind = .Invalid_State}
	}

	local_identity := identity

	if crypto.is_zero_constant_time(local_identity[:]) == 1 {
		return {kind = .Identity_Mismatch}
	}

	store^ = {
		initialized  = true,
		identity     = identity,
		revision     = 1,
		allocator    = allocator,
		encoded_size = STATE_STORE_HEADER_SIZE + 32,
		size_limit   = size_limit,
	}

	store.records = make([dynamic]State_Record, allocator)
	store.order = make([dynamic]u32, allocator)

	return {}
}

state_store_clear :: proc(store: ^State_Store) {
	if store == nil {
		return
	}

	if store.initialized {
		for record in store.records {
			state_record_release(record, store.allocator)
		}

		delete(store.records)
		delete(store.order)
	}

	crypto.zero_explicit(store, size_of(State_Store))
}

// Returned bytes borrow the store until its next mutation/clear. Never mutate
// them: stage changes in a candidate, then set and save before exposing effects.
state_store_get :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
) -> (
	[]u8,
	bool,
) {
	record, found := state_store_find_record(store, kind, name)
	return record.data, found
}

state_store_find_record :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
) -> (
	State_Record,
	bool,
) {
	if store == nil || !store.initialized {
		return {}, false
	}

	at, found := state_store_search(store, kind, name)

	if !found {
		return {}, false
	}

	return store.records[store.order[at]], true
}

state_store_delete :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
) -> State_Error {
	if store == nil || !store.initialized || store.requires_reload {
		return {kind = .Invalid_State}
	}

	if store.revision == max(u64) {
		return {kind = .Revision_Exhausted}
	}

	at, found := state_store_search(store, kind, name)

	if !found {
		return {}
	}

	position := store.order[at]
	record := store.records[position]
	store.encoded_size -= state_record_encoded_size(record)
	state_record_release(record, store.allocator)
	ordered_remove(&store.records, cast(int)position)
	ordered_remove(&store.order, at)

	// Later records moved down one place.
	for &other in store.order {
		if other > position {
			other -= 1
		}
	}

	store.revision += 1

	return {}
}

// Multiple set operations form one transaction when followed by save. A
// session snapshot and its consumed-prekey marker must be saved together.
// Until then, runtime code must neither ack plaintext nor send ciphertext.
state_store_set :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
	data: []u8,
) -> State_Error {
	if store == nil || !store.initialized || store.requires_reload {
		return {kind = .Invalid_State}
	}

	if !state_record_valid(kind, name, data) {
		return {kind = .Invalid_Record}
	}

	if store.revision == max(u64) {
		return {kind = .Revision_Exhausted}
	}

	at, found := state_store_search(store, kind, name)
	total := store.encoded_size + 1 + 2 + 4 + len(name) + len(data)

	if found {
		total -= state_record_encoded_size(store.records[store.order[at]])
	} else if len(store.records) >= MAX_STATE_RECORDS {
		return {kind = .Limit_Exceeded}
	}

	if total > state_store_size_limit(store) {
		return {kind = .Limit_Exceeded}
	}

	record, allocation := state_record_make(kind, name, data, store.allocator)

	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	if found {
		// The replacement is a new allocation: a clone may still hold the old one.
		slot := &store.records[store.order[at]]
		state_record_release(slot^, store.allocator)
		slot^ = record
	} else {
		if _, append_error := append(&store.records, record); append_error != nil {
			state_record_release(record, store.allocator)
			return {kind = .Allocation_Failed, allocation = append_error}
		}

		position := cast(u32)(len(store.records) - 1)

		if _, order_error := inject_at(&store.order, at, position); order_error != nil {
			pop(&store.records)
			state_record_release(record, store.allocator)
			return {kind = .Allocation_Failed, allocation = order_error}
		}
	}

	store.encoded_size = total
	store.revision += 1

	return {}
}

state_store_encode :: proc(dst: []u8, store: ^State_Store) -> (int, State_Error) {
	if store == nil || !store.initialized || store.revision == 0 {
		return 0, {kind = .Invalid_State}
	}

	size := 8 + 2 + 32 + 8 + 4 + 32
	for record in store.records {
		size += 1 + 2 + 4 + len(record.name) + len(record.data)
	}

	if size > state_store_size_limit(store) {
		return 0, {kind = .Limit_Exceeded}
	}

	if len(dst) < size {
		return size, {kind = .Destination_Undersized}
	}

	for record in store.records {
		if bytes.alias(dst[:size], record.data) ||
		   bytes.alias(dst[:size], transmute([]u8)record.name) {
			return 0, {kind = .Invalid_Record}
		}
	}

	at := copy(dst, transmute([]u8)STATE_STORE_MAGIC)
	endian.unchecked_put_u16be(dst[at:][:2], 1)
	at += 2
	at += copy(dst[at:], store.identity[:])
	endian.unchecked_put_u64be(dst[at:][:8], store.revision)
	at += 8
	endian.unchecked_put_u32be(dst[at:][:4], u32(len(store.records)))
	at += 4

	for record in store.records {
		dst[at] = u8(record.kind)
		at += 1
		endian.unchecked_put_u16be(dst[at:][:2], u16(len(record.name)))
		at += 2
		endian.unchecked_put_u32be(dst[at:][:4], u32(len(record.data)))
		at += 4
		at += copy(dst[at:], transmute([]u8)record.name)
		at += copy(dst[at:], record.data)
	}

	hash := sha256(dst[:at])
	copy(dst[at:], hash[:])

	return size, {}
}

// Share every record with the source instead of copying it. A later set or
// delete on either store replaces or drops only that store's reference, so
// the two diverge without touching each other. A clone that uses a different
// allocator copies the records.
state_store_clone :: proc(
	destination, source: ^State_Store,
	allocator := context.allocator,
) -> State_Error {
	if destination == nil ||
	   source == nil ||
	   !source.initialized ||
	   source.requires_reload ||
	   source.revision == 0 ||
	   source.durable_revision > source.revision {
		return {kind = .Invalid_State}
	}

	if destination == source {
		return {}
	}

	if len(source.records) > MAX_STATE_RECORDS ||
	   len(source.order) != len(source.records) ||
	   source.encoded_size > state_store_size_limit(source) {
		return {kind = .Limit_Exceeded}
	}

	next: State_Store
	defer state_store_clear(&next)

	if error := state_store_init(&next, source.identity, allocator, source.size_limit);
	   error.kind != .None {
		return error
	}

	if allocation := reserve(&next.records, len(source.records)); allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	if allocation := resize(&next.order, len(source.order)); allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	shared := allocator == source.allocator

	for record in source.records {
		if shared {
			state_record_retain(record)
			append(&next.records, record)
			continue
		}

		copied, allocation := state_record_make(record.kind, record.name, record.data, allocator)

		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		append(&next.records, copied)
	}

	copy(next.order[:], source.order[:])
	next.encoded_size = source.encoded_size
	next.revision, next.durable_revision = source.revision, source.durable_revision
	state_store_clear(destination)
	destination^ = next
	next = {}

	return {}
}

STATE_STORE_HEADER_SIZE :: 8 + 2 + 32 + 8 + 4

// Validate framing/checksum before any record allocations or live replacement.
state_store_decode_header :: proc(
	source: []u8,
	identity: [32]u8,
	size_limit := MAX_STATE_STORE_SIZE,
) -> (
	revision: u64,
	count: int,
	error: State_Error,
) {
	if len(source) < STATE_STORE_HEADER_SIZE + 32 || len(source) > size_limit {
		return 0, 0, {kind = .Invalid_Format}
	}

	if !bytes.equal(source[:8], transmute([]u8)STATE_STORE_MAGIC) {
		return 0, 0, {kind = .Invalid_Format}
	}

	digest := sha256(source[:len(source) - 32])

	if crypto.compare_constant_time(digest[:], source[len(source) - 32:]) != 1 {
		return 0, 0, {kind = .Checksum_Mismatch}
	}

	position := 8

	version := endian.unchecked_get_u16be(source[position:][:2])
	position += 2
	if version != 1 {
		return 0, 0, {kind = .Invalid_Format}
	}

	local_identity := identity

	if crypto.compare_constant_time(source[position:][:32], local_identity[:]) != 1 {
		return 0, 0, {kind = .Identity_Mismatch}
	}

	position += 32
	revision = endian.unchecked_get_u64be(source[position:][:8])
	position += 8
	record_count := endian.unchecked_get_u32be(source[position:][:4])
	position += 4

	if revision == 0 || record_count > MAX_STATE_RECORDS {
		return 0, 0, {kind = .Invalid_Format}
	}

	assert(position == STATE_STORE_HEADER_SIZE)

	return revision, cast(int)record_count, {}
}

state_store_decode_records :: proc(store: ^State_Store, source: []u8, count: int) -> State_Error {
	assert(count >= 0)
	assert(count <= MAX_STATE_RECORDS)

	if allocation := reserve(&store.records, count); allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	position, end := STATE_STORE_HEADER_SIZE, len(source) - 32

	for _ in 0 ..< count {
		if end - position < 7 {
			return {kind = .Invalid_Format}
		}

		kind := cast(State_Record_Kind)source[position]
		position += 1
		name_size := cast(int)endian.unchecked_get_u16be(source[position:][:2])
		position += 2
		data_size := cast(int)endian.unchecked_get_u32be(source[position:][:4])
		position += 4

		if name_size > 512 ||
		   data_size > MAX_STATE_RECORD_SIZE ||
		   name_size + data_size > end - position {
			return {kind = .Invalid_Format}
		}

		name := cast(string)source[position:][:name_size]
		position += name_size
		data := source[position:][:data_size]
		position += data_size

		if !state_record_valid(kind, name, data) {
			return {kind = .Invalid_Record}
		}

		record, allocation := state_record_make(kind, name, data, store.allocator)

		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		append(&store.records, record)
	}

	if position != end {
		return {kind = .Invalid_Format}
	}

	unique, allocation := state_store_reindex(store)

	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	if !unique {
		return {kind = .Invalid_Format}
	}

	return {}
}

// Replace the live store only after the entire bounded snapshot validates.
// Disk checksums detect damage; they do not authenticate or encrypt the file.
state_store_decode :: proc(
	store: ^State_Store,
	source: []u8,
	identity: [32]u8,
	allocator := context.allocator,
	size_limit := 0,
) -> State_Error {
	if store == nil || size_limit < 0 {
		return {kind = .Invalid_State}
	}

	// A reload keeps the limit the store was opened with.
	limit := size_limit

	if limit == 0 && store.initialized {
		limit = store.size_limit
	}

	revision, count, error := state_store_decode_header(
		source,
		identity,
		limit if limit > 0 else MAX_STATE_STORE_SIZE,
	)
	if error.kind != .None {
		return error
	}

	next: State_Store
	defer state_store_clear(&next)

	if init_error := state_store_init(&next, identity, allocator, limit); init_error.kind != .None {
		return init_error
	}

	if record_error := state_store_decode_records(&next, source, count);
	   record_error.kind != .None {
		return record_error
	}

	next.revision = revision
	state_store_clear(store)
	store^ = next
	next = {}

	return {}
}

// Encode straight into the temporary file through a small buffer. The snapshot
// is never held in memory a second time.
state_store_save :: proc(store: ^State_Store, path: string, create_only := false) -> State_Error {
	if store != nil && store.requires_reload {
		return {kind = .Directory_Flush_Failed}
	}

	if store == nil || !store.initialized || store.revision == 0 {
		return {kind = .Invalid_State}
	}

	if len(store.records) > MAX_STATE_RECORDS || store.encoded_size > state_store_size_limit(store) {
		return {kind = .Limit_Exceeded}
	}

	step, io_error := replace_file_durably_with(path, create_only, state_store_write, store)

	if write_error := state_write_error(step, io_error); write_error.kind != .None {
		store.requires_reload = write_error.kind == .Directory_Flush_Failed
		return write_error
	}

	store.durable_revision = store.revision

	return {}
}

@(private = "file")
State_Stream :: struct {
	file:   ^os.File,
	digest: hash.Context,
	used:   int,
	buffer: [16384]u8,
}

@(private = "file")
state_stream_flush :: proc(stream: ^State_Stream) -> os.Error {
	pending := stream.buffer[:stream.used]
	hash.update(&stream.digest, pending)
	stream.used = 0

	for at := 0; at < len(pending); {
		n, err := os.write(stream.file, pending[at:])
		at += n

		if err != nil {
			return err
		}

		if n == 0 {
			return .Short_Write
		}
	}

	return nil
}

@(private = "file")
state_stream_put :: proc(stream: ^State_Stream, data: []u8) -> os.Error {
	rest := data

	for len(rest) > 0 {
		if stream.used == len(stream.buffer) {
			state_stream_flush(stream) or_return
		}

		count := copy(stream.buffer[stream.used:], rest)
		stream.used += count
		rest = rest[count:]
	}

	return nil
}

// Emits exactly the bytes state_store_encode produces.
@(private = "file")
state_store_write :: proc(file: ^os.File, data: rawptr) -> os.Error {
	store := cast(^State_Store)data
	stream := new(State_Stream)
	defer {
		crypto.zero_explicit(stream, size_of(State_Stream))
		free(stream)
	}

	stream.file = file
	hash.init(&stream.digest, .SHA256)
	header: [STATE_STORE_HEADER_SIZE]u8
	at := copy(header[:], STATE_STORE_MAGIC)
	endian.unchecked_put_u16be(header[at:][:2], 1)
	at += 2
	at += copy(header[at:], store.identity[:])
	endian.unchecked_put_u64be(header[at:][:8], store.revision)
	at += 8
	endian.unchecked_put_u32be(header[at:][:4], u32(len(store.records)))
	state_stream_put(stream, header[:]) or_return

	for record in store.records {
		prefix: [7]u8
		prefix[0] = u8(record.kind)
		endian.unchecked_put_u16be(prefix[1:3], u16(len(record.name)))
		endian.unchecked_put_u32be(prefix[3:7], u32(len(record.data)))
		state_stream_put(stream, prefix[:]) or_return
		state_stream_put(stream, transmute([]u8)record.name) or_return
		state_stream_put(stream, record.data) or_return
	}

	state_stream_flush(stream) or_return
	digest: [32]u8
	hash.final(&stream.digest, digest[:])
	state_stream_put(stream, digest[:]) or_return
	pending := stream.buffer[:stream.used]
	stream.used = 0

	for done := 0; done < len(pending); {
		n, err := os.write(file, pending[done:])
		done += n

		if err != nil {
			return err
		}

		if n == 0 {
			return .Short_Write
		}
	}

	return nil
}

// Replace the file using a synced temporary file and sync its directory.
// Report the failing step as a State_Error.
state_atomic_write :: proc(path: string, data: []u8, create_only := false) -> State_Error {
	return state_write_error(replace_file_durably(path, data, create_only))
}

@(private = "file")
state_write_error :: proc(step: Durable_Write_Step, io_error: os.Error) -> State_Error {
	if step == .None {
		return {}
	}

	kinds := [Durable_Write_Step]State_Error_Kind {
		.None      = .None,
		.Write     = .Write_Failed,
		.Flush     = .Flush_Failed,
		.Close     = .Write_Failed,
		.Rename    = .Rename_Failed,
		.Directory = .Directory_Flush_Failed,
	}

	return {kind = kinds[step], io = io_error}
}

state_store_load :: proc(
	store: ^State_Store,
	path: string,
	identity: [32]u8,
	size_limit := 0,
) -> State_Error {
	if size_limit < 0 {
		return {kind = .Invalid_State}
	}

	limit := size_limit

	if limit == 0 && store != nil && store.initialized {
		limit = store.size_limit
	}

	largest := limit if limit > 0 else MAX_STATE_STORE_SIZE
	file, err := os.open(path)
	if err != nil {
		return {kind = .Read_Failed, io = err}
	}

	defer os.close(file)

	size, stat_err := os.file_size(file)

	if stat_err != nil {
		return {kind = .Read_Failed, io = stat_err}
	}

	if size < 0 || size > cast(i64)largest {
		return {kind = .Limit_Exceeded}
	}

	buffer, alloc_err := make([]u8, cast(int)size + 1)

	if alloc_err != nil {
		return {kind = .Allocation_Failed, allocation = alloc_err}
	}
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	used, read_err := read_file_into_bounded_buffer(file, buffer)

	if read_err != nil {
		return {kind = .Read_Failed, io = read_err}
	}

	// A previous rename succeeded but the directory entry was not confirmed.
	// Establish durability before adopting the visible file as the new baseline.
	if store != nil && store.requires_reload {
		parent, open_error := os.open(filepath.dir(path))
		if open_error != nil {
			return {kind = .Directory_Flush_Failed, io = open_error}
		}

		defer os.close(parent)

		if flush_error := os.flush(parent); flush_error != nil {
			return {kind = .Directory_Flush_Failed, io = flush_error}
		}
	}

	if err := state_store_decode(store, buffer[:used], identity, size_limit = limit); err.kind != .None {
		return err
	}

	store.durable_revision = store.revision

	return {}
}

state_record_valid :: proc(kind: State_Record_Kind, name: string, data: []u8) -> bool {
	if cast(u8)kind > cast(u8)max(State_Record_Kind) ||
	   len(name) == 0 ||
	   len(name) > 512 ||
	   len(data) > MAX_STATE_RECORD_SIZE {
		return false
	}

	for c in name {
		if c < 33 || c > 126 {
			return false
		}
	}

	#partial switch kind {
	case .Privacy_Token:
		_, valid := privacy_token_decode(data)
		return valid && device_user_jid_valid(name, false)
	case .Peer_Activity:
		// A prefix naming the tracked record, and the second it was last used.
		return len(name) > 2 && name[1] == ':' && len(data) == 8
	case .Private_Audio:
		split := bytes.index_byte(transmute([]u8)name, '|')
		return split > 0 && device_user_jid_valid(name[:split], false) &&
		       socket_inbox_id_valid(name[split+1:]) && len(data) > 8 && len(data) <= MAX_CAPTURED_AUDIO_RECORD
	case .Chat_History_Cursor:
		_, valid := decode_chat_history_cursor(data)
		return valid && device_user_jid_valid(name, false)
	case .Contact_Name:
		contact, ok := decode_saved_contact(name, data)
		return(
			ok &&
			device_user_jid_valid(name, false) &&
			contact_name_valid(contact.full_name) &&
			contact_name_valid(contact.first_name) &&
			(contact.alternate_jid == "" || device_user_jid_valid(contact.alternate_jid, false)) \
		)
	case .Contact_Profile:
		return device_user_jid_valid(name, false) && contact_name_valid(string(data))
	case .Contact_Index_MAC, .Contact_Sync_Key:
		if len(data) != 32 ||
		   len(name) > 256 ||
		   len(name) % 2 != 0 ||
		   (kind == .Contact_Index_MAC && len(name) != 64) {
			return false
		}

		for c in name {
			if !is_digit(c) && (c < 'a' || c > 'f') {
				return false
			}
		}


	case .Contact_Sync_State:
		switch name {
		case "contacts-key-id":
			return len(data) > 0 && len(data) <= 128
		case "ready":
			return len(data) == 1 && data[0] == 1
		case "cursor", "contacts-cursor":
			return len(data) == 136
		case "required-version", "server-version":
			return len(data) == 8
		case:
			return false
		}
	}

	return true
}

Durable_Write_Step :: enum {
	None,
	Write,
	Flush,
	Close,
	Rename,
	Directory,
}

// Exclusive temporary file, mode 0600, full write+fsync, atomic rename, then
// directory fsync: flushing the file protects its contents, but the directory
// entry must be durable too. Reports the step that failed. Serialize writers;
// this is a local single-process store, not a multi-writer database.
replace_file_durably :: proc(
	path: string,
	data: []u8,
	create_only := false,
) -> (
	Durable_Write_Step,
	os.Error,
) {
	source := data

	return replace_file_durably_with(path, create_only, proc(file: ^os.File, data: rawptr) -> os.Error {
		pending := (cast(^[]u8)data)^

		for at := 0; at < len(pending); {
			n, err := os.write(file, pending[at:])
			at += n

			if err != nil {
				return err
			}

			if n == 0 {
				return .Short_Write
			}
		}

		return nil
	}, &source)
}

Durable_Writer :: #type proc(file: ^os.File, data: rawptr) -> os.Error

// As replace_file_durably, with the contents produced by write.
replace_file_durably_with :: proc(
	path: string,
	create_only: bool,
	write: Durable_Writer,
	data: rawptr,
) -> (
	Durable_Write_Step,
	os.Error,
) {
	random: [8]u8
	crypto.rand_bytes(random[:])
	tmp := fmt.aprintf("%s.tmp-%016x", path, transmute(u64)random)
	defer delete(tmp)

	file, open_err := os.open(tmp, {.Write, .Create, .Excl}, {.Read_User, .Write_User})

	if open_err != nil {
		return .Write, open_err
	}

	closed, renamed := false, false
	defer {
		if !closed {
			os.close(file)
		}

		if !renamed {
			os.remove(tmp)
		}
	}

	if err := write(file, data); err != nil {
		return .Write, err
	}

	if err := os.flush(file); err != nil {
		return .Flush, err
	}

	close_err := os.close(file)
	closed = true
	if close_err != nil {
		return .Close, close_err
	}

	if create_only {
		// Publish the flushed inode only if the destination is still absent.
		if err := os.link(tmp, path); err != nil {
			return .Rename, err
		}

		if err := os.remove(tmp); err != nil {
			return .Directory, err
		}
	} else if err := os.rename(tmp, path); err != nil {
		return .Rename, err
	}

	renamed = true
	parent, parent_err := os.open(filepath.dir(path))
	if parent_err != nil {
		return .Directory, parent_err
	}

	defer os.close(parent)

	if err := os.flush(parent); err != nil {
		return .Directory, err
	}

	return .None, nil
}

// Reads until EOF or a full buffer. Callers size the buffer one byte past
// their limit so an oversized file is detected instead of truncated.
read_file_into_bounded_buffer :: proc(file: ^os.File, buffer: []u8) -> (used: int, err: os.Error) {
	for used < len(buffer) {
		n, read_err := os.read(file, buffer[used:])
		used += n
		if read_err == io.Error.EOF {
			break
		}

		if read_err != nil {
			return used, read_err
		}

		if n == 0 {
			break
		}
	}

	return used, nil
}

sha256 :: proc(src: []u8) -> [32]u8 {
	digest: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, src, digest[:])
	return digest
}

// Build a v0.2.0–v0.2.2 snapshot for an offline handoff. The source remains
// authoritative until the caller transfers ownership to the older process.
state_store_export_v0_2 :: proc(
	source: ^State_Store,
	path: string,
) -> (
	deferred_profiles: int,
	error: State_Error,
) {
	if source == nil || !source.initialized || source.revision != source.durable_revision {
		return 0, {kind = .Invalid_State}
	}

	exported: State_Store
	defer state_store_clear(&exported)

	if e := state_store_clone(&exported, source); e.kind != .None {
		return 0, e
	}

	dispositions := STATE_RECORD_V0_2_DISPOSITIONS

	for record in source.records {
		if cast(u8)record.kind > cast(u8)max(State_Record_Kind) {
			return 0, {kind = .Invalid_Record}
		}

		switch dispositions[record.kind] {
		case .Preserve:
		case .Omit:
			if e := state_store_delete(&exported, record.kind, record.name); e.kind != .None {
				return 0, e
			}

			// Older clients cannot import deferred profile names. The original
			// snapshot retains the references and all previously imported names.
			if record.kind == .Pending_Profile_History {
				deferred_profiles += 1
			}

		case .Translate:
			if e := state_store_translate_v0_2(&exported, record); e.kind != .None {
				return 0, e
			}
		}
	}

	return deferred_profiles, state_store_save(&exported, path, create_only = true)
}

// Apply the v0.2 spelling of one record to the export. A kind marked Translate
// without a rule here fails the export.
state_store_translate_v0_2 :: proc(exported: ^State_Store, record: State_Record) -> State_Error {
	#partial switch record.kind {
	case .Contact_Sync_State:
		legacy_name: string
		switch record.name {
		case "contacts-cursor":
			legacy_name = "cursor"
		case "server-version":
			legacy_name = "required-version"
		case "contacts-key-id": // This transient key hint has no v0.2 representation.
		case "ready", "cursor", "required-version":
			return {}
		case:
			return {kind = .Invalid_Record}
		}

		if e := state_store_delete(exported, record.kind, record.name); e.kind != .None {
			return e
		}

		if legacy_name != "" {
			return state_store_set(exported, record.kind, legacy_name, record.data)
		}

		return {}
	case .Processed_Message:
		// Older readers accept only the eight-byte processing timestamp.
		if processed_history_receipt(record.data) {
			return state_store_set(exported, record.kind, record.name, record.data[:8])
		}

		return {}
	case:
		return {kind = .Invalid_Record}
	}
}

// Replace the data of the record at one array position.
state_store_set_at :: proc(store: ^State_Store, position: int, data: []u8) -> State_Error {
	if store == nil || !store.initialized || position < 0 || position >= len(store.records) {
		return {kind = .Invalid_State}
	}

	old := store.records[position]
	total := store.encoded_size - len(old.data) + len(data)

	if !state_record_valid(old.kind, old.name, data) {
		return {kind = .Invalid_Record}
	}

	if total > state_store_size_limit(store) {
		return {kind = .Limit_Exceeded}
	}

	record, allocation := state_record_make(old.kind, old.name, data, store.allocator)

	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	store.records[position] = record
	state_record_release(old, store.allocator)
	store.encoded_size = total

	return {}
}

// Drop every record whose flag is set, in one pass, keeping the others in
// order. The caller advances the revision once for the whole change.
state_store_remove_marked :: proc(store: ^State_Store, remove: []bool) -> State_Error {
	if store == nil || !store.initialized || len(remove) != len(store.records) {
		return {kind = .Invalid_State}
	}

	kept := 0

	for record, position in store.records {
		if remove[position] {
			state_record_release(record, store.allocator)
			continue
		}

		store.records[kept] = record
		kept += 1
	}

	if kept == len(store.records) {
		return {}
	}

	resize(&store.records, kept)

	if _, allocation := state_store_reindex(store); allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	return {}
}

// The array position of one record.
state_store_find_position :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	name: string,
) -> (
	int,
	bool,
) {
	if store == nil || !store.initialized {
		return -1, false
	}

	at, found := state_store_search(store, kind, name)

	if !found {
		return -1, false
	}

	return cast(int)store.order[at], true
}

// The index positions of every record of one kind whose name starts with prefix.
state_store_prefix_positions :: proc(
	store: ^State_Store,
	kind: State_Record_Kind,
	prefix: string,
) -> []u32 {
	if store == nil || !store.initialized {
		return nil
	}

	first, _ := state_store_search(store, kind, prefix)
	last := first

	for last < len(store.order) {
		record := store.records[store.order[last]]

		if record.kind != kind || !strings.has_prefix(record.name, prefix) {
			break
		}

		last += 1
	}

	return store.order[first:last]
}
