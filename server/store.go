package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"
)

const ttl = 2 * time.Minute

type pairing struct {
	AddonPub       string
	AppPub         string
	AddonTokenHash [32]byte
	AppTokenHash   [32]byte
	FCMToken       string
}

type item struct {
	Data    []byte
	Created time.Time
}

type reqKey struct{ pairing, req string }

type Store struct {
	mu        sync.Mutex
	pairings  map[string]*pairing
	revoked   map[string]bool
	requests  map[reqKey]item
	responses map[reqKey]item
	waiters   map[reqKey][]chan struct{}
}

func NewStore() *Store {
	return &Store{
		pairings:  map[string]*pairing{},
		revoked:   map[string]bool{},
		requests:  map[reqKey]item{},
		responses: map[reqKey]item{},
		waiters:   map[reqKey][]chan struct{}{},
	}
}

func hashToken(t string) [32]byte { return sha256.Sum256([]byte(t)) }

func tokenMatches(h [32]byte, tok string) bool {
	g := hashToken(tok)
	return subtle.ConstantTimeCompare(h[:], g[:]) == 1
}

// CreatePairing returns false if the id is already in use or was revoked.
func (s *Store) CreatePairing(id string, p *pairing) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pairings[id]; ok || s.revoked[id] {
		return false
	}
	s.pairings[id] = p
	return true
}

type authRole int

const (
	roleAddon authRole = iota
	roleApp
)

type authResult int

const (
	authOK authResult = iota
	authNotFound
	authRevoked
	authDenied
)

// Auth validates the token for a pairing and returns a copy of it.
func (s *Store) Auth(id, tok string, role authRole) (pairing, authResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[id]
	if !ok {
		if s.revoked[id] {
			return pairing{}, authRevoked
		}
		return pairing{}, authNotFound
	}
	h := p.AddonTokenHash
	if role == roleApp {
		h = p.AppTokenHash
	}
	if !tokenMatches(h, tok) {
		return pairing{}, authDenied
	}
	return *p, authOK
}

func (s *Store) SetFCMToken(id, tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pairings[id]; ok {
		p.FCMToken = tok
	}
}

func (s *Store) Revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pairings, id)
	s.revoked[id] = true
	for k := range s.requests {
		if k.pairing == id {
			delete(s.requests, k)
		}
	}
	for k := range s.responses {
		if k.pairing == id {
			delete(s.responses, k)
		}
	}
}

func (s *Store) PutRequest(pid, rid string, data []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := reqKey{pid, rid}
	if _, ok := s.requests[k]; ok {
		return false
	}
	s.requests[k] = item{data, time.Now()}
	return true
}

func (s *Store) GetRequest(pid, rid string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.requests[reqKey{pid, rid}]
	if !ok || time.Since(it.Created) > ttl {
		return nil, false
	}
	return it.Data, true
}

// PutResponse stores a response for an existing request, only once.
func (s *Store) PutResponse(pid, rid string, data []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := reqKey{pid, rid}
	if _, ok := s.requests[k]; !ok {
		return false
	}
	if _, ok := s.responses[k]; ok {
		return false
	}
	s.responses[k] = item{data, time.Now()}
	delete(s.requests, k)
	for _, ch := range s.waiters[k] {
		close(ch)
	}
	delete(s.waiters, k)
	return true
}

// WaitResponse returns a response (consuming it) or a channel signalled when one arrives.
func (s *Store) WaitResponse(pid, rid string) ([]byte, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := reqKey{pid, rid}
	if it, ok := s.responses[k]; ok {
		delete(s.responses, k)
		return it.Data, nil
	}
	ch := make(chan struct{})
	s.waiters[k] = append(s.waiters[k], ch)
	return nil, ch
}

func (s *Store) TakeResponse(pid, rid string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := reqKey{pid, rid}
	it, ok := s.responses[k]
	if ok {
		delete(s.responses, k)
	}
	return it.Data, ok
}

func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, it := range s.requests {
		if time.Since(it.Created) > ttl {
			delete(s.requests, k)
		}
	}
	for k, it := range s.responses {
		if time.Since(it.Created) > ttl {
			delete(s.responses, k)
		}
	}
}
