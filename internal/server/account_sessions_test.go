package server

import "testing"

// "Sign out all others" ends the user's other sessions, and only those.
func TestRevokeOtherSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	here, there, someone := e.browser(), e.browser(), e.browser()
	here.signup("maya@example.com")
	there.passwordLogin("maya@example.com", strongPW)
	someone.signup("sam@example.com")
	_, acc := here.account()
	if len(acc.Sessions) != 2 {
		t.Fatalf("%d sessions, want 2", len(acc.Sessions))
	}
	if st, _ := here.call("DELETE", "/api/v1/account/sessions", "wrong", nil); st != 403 {
		t.Errorf("without the CSRF token: %d", st)
	}
	if st, _ := there.account(); st != 200 {
		t.Fatalf("signed out by a refused call: %d", st)
	}
	if st, _ := here.call("DELETE", "/api/v1/account/sessions", acc.CSRF, nil); st != 204 {
		t.Fatalf("sign out all others: %d", st)
	}
	if st, _ := there.account(); st != 401 {
		t.Errorf("the other browser: %d, want 401", st)
	}
	if st, acc := here.account(); st != 200 || len(acc.Sessions) != 1 || !acc.Sessions[0].Current {
		t.Errorf("this browser: %d %+v", st, acc.Sessions)
	}
	if st, _ := someone.account(); st != 200 {
		t.Errorf("another user: %d", st)
	}
}
