package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestNegotiateLang(t *testing.T) {
	cases := []struct{ explicit, accept, want string }{
		{"ru", "zh-CN", langRU},
		{"en", "ru", langEN},
		{"zh", "en", langZH},
		{"", "ru-RU,ru;q=0.9,en;q=0.8", langRU},
		{"", "zh-CN,zh;q=0.9", langZH},
		{"", "en-US,en;q=0.9", langEN},
		{"", "de-DE,de;q=0.9", langZH}, // unknown -> product default
		{"xx", "", langZH},
		{"", "", langZH},
	}
	for _, c := range cases {
		if got := negotiateLang(c.explicit, c.accept); got != c.want {
			t.Errorf("negotiateLang(%q,%q)=%q want %q", c.explicit, c.accept, got, c.want)
		}
	}
}

func TestLocalizedTextLegacyAndObject(t *testing.T) {
	var legacy localizedText
	if err := json.Unmarshal([]byte(`"中文简介"`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.get(langZH) != "中文简介" || legacy.get(langEN) != "中文简介" || legacy.get(langRU) != "中文简介" {
		t.Fatalf("legacy string must be treated as zh with fallback: %+v", legacy)
	}
	var obj localizedText
	if err := json.Unmarshal([]byte(`{"zh":"中文","en":"English","ru":"Русский"}`), &obj); err != nil {
		t.Fatal(err)
	}
	if obj.get(langEN) != "English" || obj.get(langRU) != "Русский" || obj.get(langZH) != "中文" {
		t.Fatalf("object form broken: %+v", obj)
	}
	// Old-format catalog (plain strings) must still parse.
	old := []byte(`{"schema_version":1,"updated_at":"2026-01-01","entries":[{
		"id":"mc","name":"Midnight Commander","category":"系统工具",
		"description":"终端文件管理器","method":"feed","packages":["mc"],
		"architectures":["mipsel-3.4"]}]}`)
	cat, err := parseCatalog(old)
	if err != nil {
		t.Fatalf("legacy catalog must parse: %v", err)
	}
	if cat.Entries[0].Description.get(langRU) != "终端文件管理器" {
		t.Fatal("legacy description fallback broken")
	}
}

func TestEmbeddedCatalogTrilingualCompleteness(t *testing.T) {
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Entries) != 72 {
		t.Fatalf("expected 72 entries, got %d", len(cat.Entries))
	}
	for _, e := range cat.Entries {
		fields := map[string]localizedText{
			"name": e.Name, "description": e.Description,
			"size_hint": e.SizeHint, "risk": e.Risk, "source": e.Source,
		}
		for field, v := range fields {
			if strings.TrimSpace(v.ZH) != "" &&
				(strings.TrimSpace(v.EN) == "" || strings.TrimSpace(v.RU) == "") {
				t.Errorf("entry %s field %s missing en/ru translation: %+v", e.ID, field, v)
			}
		}
		if e.Name.ZH == "" || e.Name.EN == "" || e.Name.RU == "" ||
			e.Description.ZH == "" || e.Description.EN == "" || e.Description.RU == "" {
			t.Errorf("entry %s name/description must be trilingual", e.ID)
		}
		for _, lang := range []string{langZH, langEN, langRU} {
			if categoryName(e.Category, lang) == "" {
				t.Errorf("category %q has no %s name", e.Category, lang)
			}
		}
	}
}

var verbRe = regexp.MustCompile(`%[#0\- +]*\d*(?:\.\d+)?[vTtbcdoOqUxXeEfFgGspw%]`)

func TestServerMessagesComplete(t *testing.T) {
	for key, m := range serverMessages {
		for i, s := range m {
			if strings.TrimSpace(s) == "" {
				t.Errorf("message %s lang %d empty", key, i)
			}
		}
		// Format verbs (excluding %%) must match across languages in count
		// and kind, so tr() formatting cannot break in en/ru.
		var counts [3][]string
		for i, s := range m {
			for _, v := range verbRe.FindAllString(s, -1) {
				if v != "%%" {
					counts[i] = append(counts[i], v[len(v)-1:])
				}
			}
		}
		if strings.Join(counts[0], ",") != strings.Join(counts[1], ",") ||
			strings.Join(counts[0], ",") != strings.Join(counts[2], ",") {
			t.Errorf("message %s format verbs differ: zh=%v en=%v ru=%v", key, counts[0], counts[1], counts[2])
		}
	}
	// Safety wording must exist in all languages (spot check key phrases).
	if !strings.Contains(trLang(langEN, "download_fail_no_fallback", "x"), "no fallback") {
		t.Error("en no-fallback wording missing")
	}
	if !strings.Contains(trLang(langRU, "restored_default"), "восстановлено по умолчанию") {
		t.Error("ru restored-default wording missing")
	}
}
