package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeNotifier struct {
	mu   sync.Mutex
	last [3]string
}

func (f *fakeNotifier) Notify(_ context.Context, tok, pid, rid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = [3]string{tok, pid, rid}
	return nil
}

func do(t *testing.T, ts *httptest.Server, method, path, tok, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestFlowAndRevocation(t *testing.T) {
	fn := &fakeNotifier{}
	s := &Server{store: NewStore(), notifier: fn, lim: newLimiter(1000, 1000)}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	pid := "AAAAAAAAAAAAAAAAAAAAAA"
	addonTok := "addon-token-0123456789"
	code, _ := do(t, ts, "GET", "/v1/pairings/"+pid, addonTok, "")
	if code != 404 {
		t.Fatalf("pending want 404 got %d", code)
	}
	code, body := do(t, ts, "POST", "/v1/pairings", "", `{"id":"`+pid+`","addon_pub":"a","addon_token":"`+addonTok+`","app_pub":"b","fcm_token":"fcm1"}`)
	if code != 201 {
		t.Fatalf("create %d %s", code, body)
	}
	var created struct {
		AppToken string `json:"app_token"`
	}
	json.Unmarshal([]byte(body), &created)

	if code, _ := do(t, ts, "GET", "/v1/pairings/"+pid, "wrong", ""); code != 401 {
		t.Fatalf("bad token want 401 got %d", code)
	}
	if code, _ := do(t, ts, "GET", "/v1/pairings/"+pid, created.AppToken, ""); code != 401 {
		t.Fatalf("app token on addon endpoint want 401 got %d", code)
	}
	if code, b := do(t, ts, "GET", "/v1/pairings/"+pid, addonTok, ""); code != 200 || !strings.Contains(b, `"b"`) {
		t.Fatalf("get pairing %d %s", code, b)
	}

	rid := "RRRRRRRRRRRRRRRRRRRRRR"
	env := `{"id":"` + rid + `","ct":"x"}`
	if code, _ := do(t, ts, "POST", "/v1/pairings/"+pid+"/requests", addonTok, env); code != 202 {
		t.Fatalf("post request %d", code)
	}
	if fn.last != [3]string{"fcm1", pid, rid} {
		t.Fatalf("notify %v", fn.last)
	}
	if code, b := do(t, ts, "GET", "/v1/pairings/"+pid+"/requests/"+rid, created.AppToken, ""); code != 200 || b != env {
		t.Fatalf("get request %d %s", code, b)
	}

	done := make(chan string)
	go func() {
		_, b := do(t, ts, "GET", "/v1/pairings/"+pid+"/requests/"+rid+"/response?wait=10", addonTok, "")
		done <- b
	}()
	resp := `{"id":"` + rid + `","ct":"y"}`
	for {
		if code, _ := do(t, ts, "PUT", "/v1/pairings/"+pid+"/requests/"+rid+"/response", created.AppToken, resp); code == 204 {
			break
		}
		// request may still be waiting to be consumed; retry is not expected here
		t.Fatal("put response failed")
	}
	if b := <-done; b != resp {
		t.Fatalf("long-poll got %q", b)
	}

	if code, _ := do(t, ts, "DELETE", "/v1/pairings/"+pid, created.AppToken, ""); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if code, _ := do(t, ts, "GET", "/v1/pairings/"+pid, addonTok, ""); code != 410 {
		t.Fatalf("revoked want 410 got %d", code)
	}
	if code, _ := do(t, ts, "POST", "/v1/pairings/"+pid+"/requests", addonTok, env); code != 410 {
		t.Fatalf("request after revoke want 410 got %d", code)
	}
	if code, _ := do(t, ts, "POST", "/v1/pairings", "", `{"id":"`+pid+`","addon_pub":"a","addon_token":"`+addonTok+`","app_pub":"b","fcm_token":"f"}`); code != 409 {
		t.Fatalf("re-create revoked id want 409 got %d", code)
	}
}
