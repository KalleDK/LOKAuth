package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

const maxBody = 16 << 10

type Server struct {
	store    *Store
	notifier Notifier
	lim      *limiter
	trustXFF bool
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/pairings", s.createPairing)
	mux.HandleFunc("GET /v1/pairings/{id}", s.getPairing)
	mux.HandleFunc("PUT /v1/pairings/{id}/fcm-token", s.putFCM)
	mux.HandleFunc("DELETE /v1/pairings/{id}", s.deletePairing)
	mux.HandleFunc("POST /v1/pairings/{id}/requests", s.postRequest)
	mux.HandleFunc("GET /v1/pairings/{id}/requests/{rid}", s.getRequest)
	mux.HandleFunc("PUT /v1/pairings/{id}/requests/{rid}/response", s.putResponse)
	mux.HandleFunc("GET /v1/pairings/{id}/requests/{rid}/response", s.getResponse)
	return s.limit(mux)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustXFF {
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			return strings.TrimSpace(strings.Split(v, ",")[0])
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.lim.Allow(s.clientIP(r)) {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return nil, false
	}
	return b, true
}

// authorize checks the token and writes the error response on failure.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, role authRole) (string, pairing, bool) {
	id := r.PathValue("id")
	if !idRe.MatchString(id) {
		http.Error(w, "bad id", http.StatusBadRequest)
		return "", pairing{}, false
	}
	p, res := s.store.Auth(id, bearer(r), role)
	switch res {
	case authOK:
		return id, p, true
	case authRevoked:
		http.Error(w, "revoked", http.StatusGone)
	case authNotFound:
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
	return "", pairing{}, false
}

func (s *Server) createPairing(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r)
	if !ok {
		return
	}
	var in struct {
		ID         string `json:"id"`
		AddonPub   string `json:"addon_pub"`
		AddonToken string `json:"addon_token"`
		AppPub     string `json:"app_pub"`
		FCMToken   string `json:"fcm_token"`
	}
	if json.Unmarshal(b, &in) != nil || !idRe.MatchString(in.ID) || in.AddonPub == "" ||
		len(in.AddonToken) < 16 || in.AppPub == "" || in.FCMToken == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	appToken := randToken()
	p := &pairing{
		AddonPub: in.AddonPub, AppPub: in.AppPub, FCMToken: in.FCMToken,
		AddonTokenHash: hashToken(in.AddonToken), AppTokenHash: hashToken(appToken),
	}
	if !s.store.CreatePairing(in.ID, p) {
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"app_token": appToken})
}

func (s *Server) getPairing(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.authorize(w, r, roleAddon)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"app_pub": p.AppPub})
}

func (s *Server) putFCM(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorize(w, r, roleApp)
	if !ok {
		return
	}
	b, ok := readBody(w, r)
	if !ok {
		return
	}
	var in struct {
		FCMToken string `json:"fcm_token"`
	}
	if json.Unmarshal(b, &in) != nil || in.FCMToken == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.store.SetFCMToken(id, in.FCMToken)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deletePairing(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorize(w, r, roleApp)
	if !ok {
		return
	}
	s.store.Revoke(id)
	w.WriteHeader(http.StatusNoContent)
}

// envelopeID extracts and validates the request id from an envelope without reading the ciphertext.
func envelopeID(b []byte) (string, bool) {
	var e struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(b, &e) != nil || !idRe.MatchString(e.ID) {
		return "", false
	}
	return e.ID, true
}

func (s *Server) postRequest(w http.ResponseWriter, r *http.Request) {
	id, p, ok := s.authorize(w, r, roleAddon)
	if !ok {
		return
	}
	b, ok := readBody(w, r)
	if !ok {
		return
	}
	rid, ok := envelopeID(b)
	if !ok {
		http.Error(w, "bad envelope", http.StatusBadRequest)
		return
	}
	if !s.store.PutRequest(id, rid, b) {
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.notifier.Notify(ctx, p.FCMToken, id, rid); err != nil {
		log.Printf("notify failed: %v", err)
		http.Error(w, "push failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) getRequest(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorize(w, r, roleApp)
	if !ok {
		return
	}
	data, found := s.store.GetRequest(id, r.PathValue("rid"))
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func (s *Server) putResponse(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorize(w, r, roleApp)
	if !ok {
		return
	}
	b, ok := readBody(w, r)
	if !ok {
		return
	}
	if !s.store.PutResponse(id, r.PathValue("rid"), b) {
		http.Error(w, "not found or already answered", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getResponse(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.authorize(w, r, roleAddon)
	if !ok {
		return
	}
	rid := r.PathValue("rid")
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 30 {
		wait = 30
	}
	data, ch := s.store.WaitResponse(id, rid)
	if data == nil && wait > 0 {
		select {
		case <-ch:
			data, _ = s.store.TakeResponse(id, rid)
		case <-time.After(time.Duration(wait) * time.Second):
		case <-r.Context().Done():
			return
		}
	}
	if data == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
