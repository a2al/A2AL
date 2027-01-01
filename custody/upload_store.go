// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al"
)

const (
	UploadStatusPending   = "pending"
	UploadStatusUploading = "uploading"
	UploadStatusDone      = "done"
	UploadStatusFailed    = "failed"
	UploadStatusCanceled  = "canceled"

	maxPersistedUploadTasks = 200
)

// BlobUploadTask tracks one asynchronous resumable encrypted blob upload.
type BlobUploadTask struct {
	TaskID        string `json:"task_id"`
	OwnerAID      string `json:"owner_aid"`
	ObjectID      string `json:"object_id"`
	SourcePath    string `json:"source_path"`
	SourceSize    int64  `json:"source_size"`
	SourceMtime   int64  `json:"source_mtime"`
	ScopePeer     string `json:"scope_peer,omitempty"`
	CustodianURI  string `json:"custodian_uri"`
	BoxOwner      string `json:"box_owner"`
	To            string `json:"to,omitempty"`
	Inbound       bool   `json:"inbound,omitempty"`
	AuthKind      string `json:"auth_kind,omitempty"`
	AuthData      string `json:"auth_data,omitempty"`
	BlobID        string `json:"blob_id"`
	Key           string `json:"key"`
	Nonce         string `json:"nonce"`
	ChunkSize     uint32 `json:"chunk_size"`
	PlainSize     int64  `json:"plain_size"`
	EncSize       int64  `json:"enc_size"`
	ReadTokenHash string `json:"read_token_hash"`
	TTLSec        uint32 `json:"ttl_sec,omitempty"`
	Status        string `json:"status"`
	UploadedBytes int64  `json:"uploaded_bytes"`
	Error         string `json:"error,omitempty"`
	Retryable     bool   `json:"retryable,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// BlobUploadSummary is the safe read-only view exposed over HTTP / SSE
// (omits local filesystem path, encryption key, nonce, and bearer secret).
type BlobUploadSummary struct {
	TaskID        string `json:"task_id"`
	ObjectID      string `json:"object_id"`
	CustodianURI  string `json:"custodian_uri"`
	BoxOwner      string `json:"box_owner"`
	BlobID        string `json:"blob_id"`
	Status        string `json:"status"`
	UploadedBytes int64  `json:"uploaded_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	Error         string `json:"error,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// Summary returns the redacted public status summary for t.
func (t BlobUploadTask) Summary() BlobUploadSummary {
	return BlobUploadSummary{
		TaskID:        t.TaskID,
		ObjectID:      t.ObjectID,
		CustodianURI:  t.CustodianURI,
		BoxOwner:      t.BoxOwner,
		BlobID:        t.BlobID,
		Status:        t.Status,
		UploadedBytes: t.UploadedBytes,
		TotalBytes:    t.EncSize,
		Error:         t.Error,
		CreatedAt:     t.CreatedAt,
		UpdatedAt:     t.UpdatedAt,
	}
}

// IsActive reports whether the task is still queued or actively uploading.
func (t BlobUploadTask) IsActive() bool {
	return t.Status == UploadStatusPending || t.Status == UploadStatusUploading
}

type uploadDisk struct {
	Tasks []*BlobUploadTask `json:"tasks,omitempty"`
}

// BlobUploadStore persists per-AID upload tasks under {dataDir}/custody/uploads/<aid-hex>.json.
// Never creates files or directories until Upsert is called.
type BlobUploadStore struct {
	path  string
	mu    sync.Mutex
	now   func() time.Time
	tasks map[string]*BlobUploadTask
}

// DefaultUploadStorePath returns {dataDir}/custody/uploads/<aid-hex>.json.
func DefaultUploadStorePath(dataDir string, aid a2al.Address) string {
	return filepath.Join(dataDir, "custody", "uploads", hex.EncodeToString(aid[:])+".json")
}

// OpenBlobUploadStore loads an existing upload store or initializes an empty in-memory store.
func OpenBlobUploadStore(path string) (*BlobUploadStore, error) {
	s := &BlobUploadStore{
		path:  path,
		now:   time.Now,
		tasks: make(map[string]*BlobUploadTask),
	}
	if b, err := os.ReadFile(path); err == nil {
		var d uploadDisk
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, err
		}
		for _, t := range d.Tasks {
			if t != nil && t.TaskID != "" {
				// Any task that was "uploading" when the process crashed restarts as "pending".
				if t.Status == UploadStatusUploading {
					t.Status = UploadStatusPending
				}
				s.tasks[t.TaskID] = t
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *BlobUploadStore) saveLocked() error {
	list := make([]*BlobUploadTask, 0, len(s.tasks))
	for _, t := range s.tasks {
		list = append(list, t)
	}
	slices.SortFunc(list, func(a, b *BlobUploadTask) int {
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt > b.CreatedAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.TaskID, b.TaskID)
	})
	if len(list) > maxPersistedUploadTasks {
		// Retain all active tasks plus newest finished tasks up to cap.
		kept := make([]*BlobUploadTask, 0, maxPersistedUploadTasks)
		for _, t := range list {
			if t.IsActive() {
				kept = append(kept, t)
			}
		}
		for _, t := range list {
			if len(kept) >= maxPersistedUploadTasks {
				break
			}
			if !t.IsActive() {
				kept = append(kept, t)
			}
		}
		list = kept
		s.tasks = make(map[string]*BlobUploadTask, len(list))
		for _, t := range list {
			s.tasks[t.TaskID] = t
		}
	}
	b, err := json.MarshalIndent(uploadDisk{Tasks: list}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.path, b)
}

// Upsert inserts or updates a task and persists the store.
func (s *BlobUploadStore) Upsert(task BlobUploadTask) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Unix()
	if task.CreatedAt == 0 {
		task.CreatedAt = now
	}
	task.UpdatedAt = now
	cp := task
	s.tasks[cp.TaskID] = &cp
	return s.saveLocked()
}

// Get returns a snapshot copy of taskID.
func (s *BlobUploadStore) Get(taskID string) (BlobUploadTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[taskID]
	if !ok || t == nil {
		return BlobUploadTask{}, false
	}
	return *t, true
}

// FindByBlob returns an existing task matching (custodianURI, blobID), if any.
func (s *BlobUploadStore) FindByBlob(custodianURI, blobID string) (BlobUploadTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tasks {
		if t != nil && t.CustodianURI == custodianURI && strings.EqualFold(t.BlobID, blobID) {
			return *t, true
		}
	}
	return BlobUploadTask{}, false
}

// Update mutates taskID under lock and persists if found.
func (s *BlobUploadStore) Update(taskID string, fn func(*BlobUploadTask)) (BlobUploadTask, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[taskID]
	if !ok || t == nil {
		return BlobUploadTask{}, false, nil
	}
	fn(t)
	t.UpdatedAt = s.now().Unix()
	cp := *t
	if err := s.saveLocked(); err != nil {
		return cp, true, err
	}
	return cp, true, nil
}

// List returns all tasks sorted newest first.
func (s *BlobUploadStore) List() []BlobUploadTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BlobUploadTask, 0, len(s.tasks))
	for _, t := range s.tasks {
		if t != nil {
			out = append(out, *t)
		}
	}
	slices.SortFunc(out, func(a, b BlobUploadTask) int {
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt > b.CreatedAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.TaskID, b.TaskID)
	})
	return out
}

// ActiveCount returns the count of pending + uploading tasks in this store.
func (s *BlobUploadStore) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.tasks {
		if t != nil && t.IsActive() {
			n++
		}
	}
	return n
}

// ResumableTasks returns pending tasks plus recent retryable failed tasks (<24h)
// sorted oldest first for cold-start / netchange / recovery auto-resume.
func (s *BlobUploadStore) ResumableTasks(nowUnix int64) []BlobUploadTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BlobUploadTask, 0)
	for _, t := range s.tasks {
		if t == nil {
			continue
		}
		if t.Status == UploadStatusPending {
			out = append(out, *t)
			continue
		}
		if t.Status == UploadStatusFailed && t.Retryable && t.UpdatedAt+BlobStalePartTTLSec > nowUnix {
			out = append(out, *t)
		}
	}
	slices.SortFunc(out, func(a, b BlobUploadTask) int {
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt < b.CreatedAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.TaskID, b.TaskID)
	})
	return out
}
