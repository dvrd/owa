package whatsapp_test

import "core:slice"
import "core:testing"
import wa "shared:whatsapp"

@(test)
binary_token_dictionary_prefixes_select_the_expected_wire_table :: proc(t: ^testing.T) {
	testing.expect_value(t, wa.SINGLE_BYTE_TOKENS[3], "s.whatsapp.net")
	testing.expect_value(t, wa.SINGLE_BYTE_TOKENS[235], "screen_height")

	first_tokens := [4]string{"read-self", "reject", "64", "1724"}

	for expected, index in first_tokens {
		// Uncompressed node, one-element list, dictionary prefix, token index.
		wire := [5]u8{0, 248, 1, u8(236 + index), 0}

		document, err := wa.binary_node_decode(wire[:])
		defer wa.binary_document_destroy(&document)

		testing.expect_value(t, err.kind, wa.Binary_Node_Error_Kind.None)
		testing.expect_value(t, document.root.tag, expected)
	}
}

// The lookup this index replaced: scan every slot from the last to the first.
token_reference_slot :: proc(single: []string, double: [][256]string, value: string) -> int {
	for slot := len(single) + len(double) * 256 - 1; slot >= 0; slot -= 1 {
		if wa.binary_token_slot_spelling(single, double, slot) == value {
			return slot
		}
	}

	return -1
}

@(test)
binary_token_index_selects_the_reference_slot_for_every_spelling_and_miss :: proc(t: ^testing.T) {
	single, double := wa.SINGLE_BYTE_TOKENS[:], wa.DOUBLE_BYTE_TOKENS[:]
	index := wa.binary_token_index[:]
	testing.expect_value(t, len(index), 1260)
	testing.expect_value(t, size_of(wa.binary_token_index), 2520)
	seen: [1260]bool

	for slot, position in index {
		testing.expect(t, !seen[slot], "the index repeats a slot")
		seen[slot] = true

		if position > 0 {
			before := wa.binary_token_slot_spelling(single, double, int(index[position - 1]))
			testing.expect(t, before <= wa.binary_token_slot_spelling(single, double, int(slot)))
		}
	}

	most := 0

	for slot in 0 ..< len(index) {
		spelling := wa.binary_token_slot_spelling(single, double, slot)
		expected := token_reference_slot(single, double, spelling)
		found, inspected := wa.binary_token_index_find(index, single, double, spelling)
		testing.expect_value(t, found, expected)
		most = max(most, inspected)
		wire: [2]u8
		writer := wa.Binary_Writer{dst = wire[:], limit = 2}

		testing.expect(t, wa.binary_write_token(&writer, spelling) && writer.err.kind == .None)

		if expected < 236 {
			testing.expect(t, writer.used == 1 && int(wire[0]) == expected)
		} else {
			testing.expect_value(t, writer.used, 2)
			testing.expect_value(t, int(wire[0]), 236 + (expected - 236) / 256)
			testing.expect_value(t, int(wire[1]), (expected - 236) % 256)
		}
	}

	// Before the first spelling, after the last, and beside existing ones.
	misses := [?]string {
		"valid-text-outside-this-dictionary",
		"\x01",
		"\x7f",
		"messag",
		"messagf",
		"message\x00",
		"Message",
		"s.whatsapp.ne",
		"s.whatsapp.net ",
	}

	for miss in misses {
		testing.expect_value(t, token_reference_slot(single, double, miss), -1)
		found, inspected := wa.binary_token_index_find(index, single, double, miss)
		testing.expect_value(t, found, -1)
		most = max(most, inspected)
		wire: [2]u8
		writer := wa.Binary_Writer{dst = wire[:], limit = 2}

		testing.expect(t, !wa.binary_write_token(&writer, miss) && writer.used == 0)
	}

	testing.expect(t, most <= 11, "a lookup read more than 11 slots")
}

@(test)
binary_token_index_prefers_the_highest_slot_for_a_duplicate_spelling :: proc(t: ^testing.T) {
	single := [4]string{"", "twice", "both", "twice"}

	double := new([1][256]string)
	defer free(double)

	for &spelling, position in double[0] {
		spelling = "filler"
		if position == 5 {
			spelling = "both"
		}
	}

	index := make([]u16, len(single) + 256)
	defer delete(index)

	wa.binary_token_index_build(index, single[:], double[:])
	sorted := slice.is_sorted_by(index, proc(a, b: u16) -> bool {return a < b})
	testing.expect(t, !sorted, "the synthetic index should not be in slot order")
	cases := [?]struct {
		value: string,
		slot:  int,
	}{{"", 0}, {"twice", 3}, {"both", 4 + 5}, {"filler", 4 + 255}, {"absent", -1}}

	for c in cases {
		testing.expect_value(t, token_reference_slot(single[:], double[:], c.value), c.slot)
		found, inspected := wa.binary_token_index_find(index, single[:], double[:], c.value)
		testing.expect_value(t, found, c.slot)
		testing.expect(t, inspected <= 9)
	}
}
