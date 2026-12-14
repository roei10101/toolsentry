package scan

import "testing"

func TestSkeleton(t *testing.T) {
	tests := []struct{ a, b string }{
		{"send_email", "send_emaіl"}, // Cyrillic і
		{"read_file", "rеad_filе"},   // Cyrillic е twice
		{"read_file", "read-file"},   // separator
		{"read_file", "read.file"},   // separator
		{"get_token", "gеt_tοken"},   // Cyrillic е, Greek ο
		{"list_files", "ｌｉｓｔ_ｆｉｌｅｓ"}, // fullwidth
		{"delete_repo", "delete\u200b_repo"},
		{"Kill_Process", "kill_process"},
		{"PAYMENT", "РАУМЕNТ"}, // Cyrillic Р, А, У, М, Е, Т
	}
	for _, tt := range tests {
		if skeleton(tt.a) != skeleton(tt.b) {
			t.Errorf("skeleton(%q) = %q, skeleton(%q) = %q, want equal", tt.a, skeleton(tt.a), tt.b, skeleton(tt.b))
		}
	}
}

func TestSkeletonKeepsDistinctNamesApart(t *testing.T) {
	for _, pair := range [][2]string{
		{"get_v1", "get_vl"},
		{"read_file", "read_files"},
		{"send", "sent"},
		{"файл", "fail"}, // a real Cyrillic word, not a look-alike
	} {
		if skeleton(pair[0]) == skeleton(pair[1]) {
			t.Errorf("%q and %q share the skeleton %q", pair[0], pair[1], skeleton(pair[0]))
		}
	}
}
