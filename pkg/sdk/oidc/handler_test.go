package oidc

import "testing"

func TestSafeNext(t *testing.T) {
	testCases := []struct {
		input string
		want  string
	}{
		{"/policy?q=a%20b", "/policy?q=a%20b"},
		{" /policy ", "/policy"},
		{"https://other.example/", "/"},
		{"//other.example/", "/"},
		{`/\other.example/`, "/"},
		{"/%5cother.example/", "/"},
		{"/\t/other.example/", "/"},
		{"/%2fother.example/", "/"},
	}
	for _, tc := range testCases {
		if got := safeNext(tc.input); got != tc.want {
			t.Errorf("回跳地址 %q 处理为 %q，期望 %q", tc.input, got, tc.want)
		}
	}
}
