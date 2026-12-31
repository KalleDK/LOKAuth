package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"golang.org/x/oauth2/google"
)

type Notifier interface {
	Notify(ctx context.Context, fcmToken, pairingID, requestID string) error
}

type logNotifier struct{}

func (logNotifier) Notify(_ context.Context, _, pairingID, requestID string) error {
	log.Printf("push (no FCM configured): pairing=%s request=%s", pairingID, requestID)
	return nil
}

type fcmNotifier struct {
	project string
	client  *http.Client
}

func newFCMNotifier(credsFile string) (*fcmNotifier, error) {
	raw, err := os.ReadFile(credsFile)
	if err != nil {
		return nil, err
	}
	var c struct {
		ProjectID string `json:"project_id"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.ProjectID == "" {
		return nil, fmt.Errorf("invalid service account file")
	}
	creds, err := google.CredentialsFromJSON(context.Background(), raw, "https://www.googleapis.com/auth/firebase.messaging")
	if err != nil {
		return nil, err
	}
	return &fcmNotifier{project: c.ProjectID, client: newOAuthClient(creds)}, nil
}

func (f *fcmNotifier) Notify(ctx context.Context, token, pairingID, requestID string) error {
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"token":   token,
		"data":    map[string]string{"pairing_id": pairingID, "request_id": requestID},
		"android": map[string]any{"priority": "HIGH", "ttl": "120s"},
	}})
	req, err := http.NewRequestWithContext(ctx, "POST",
		fmt.Sprintf("https://fcm.googleapis.com/v1/projects/%s/messages:send", f.project), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("fcm status %d: %s", resp.StatusCode, b)
	}
	return nil
}
