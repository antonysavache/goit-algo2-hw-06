package main

import "testing"

func TestCheckPasswordUniqueness(t *testing.T) {
	bloom, err := NewBloomFilter(1000, 3)
	if err != nil {
		t.Fatal(err)
	}

	for _, password := range []string{"password123", "admin123", "qwerty123"} {
		if err := bloom.Add(password); err != nil {
			t.Fatal(err)
		}
	}

	results := CheckPasswordUniqueness(bloom, []string{"password123", "newpassword", "admin123", "guest", ""})

	assertStatus(t, results, "password123", "вже використаний")
	assertStatus(t, results, "newpassword", "унікальний")
	assertStatus(t, results, "admin123", "вже використаний")
	assertStatus(t, results, "guest", "унікальний")
	assertStatus(t, results, "", "некоректне значення")
}

func assertStatus(t *testing.T, results map[string]string, password, expected string) {
	t.Helper()
	if results[password] != expected {
		t.Fatalf("password %q: expected %q, got %q", password, expected, results[password])
	}
}
