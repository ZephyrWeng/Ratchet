package task

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"ratchet/internal/core/vuln"
)

var ErrNotFound = errors.New("task not found")

// Store is the persistence contract. The file implementation ships here because
// it has to work with no infrastructure; a PostgreSQL implementation is a drop-in
// replacement once the service is deployed, and the interface is narrow on
// purpose so that swap stays cheap.
type Store interface {
	Save(*Task) error
	Get(id string) (*Task, error)
	List() ([]*Task, error)
	SaveBaseline(repoKey string, findings []vuln.Finding) error
	LoadBaseline(repoKey string) ([]vuln.Finding, error)
}

// FileStore keeps one JSON document per task. Writes are atomic (temp + rename)
// so a crash mid-write cannot leave an unreadable task behind — the same reason
// open-code-review writes its session records through a single guarded path.
type FileStore struct {
	dir string
	mu  sync.RWMutex
}

func NewFileStore(dir string) (*FileStore, error) {
	for _, sub := range []string{"tasks", "baselines"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, fmt.Errorf("create store dir: %w", err)
		}
	}
	return &FileStore{dir: dir}, nil
}

func (s *FileStore) Save(t *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.ID == "" {
		return fmt.Errorf("task has no id")
	}
	return writeJSONAtomic(filepath.Join(s.dir, "tasks", t.ID+".json"), t)
}

func (s *FileStore) Get(id string) (*Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if strings.ContainsAny(id, `/\`) {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "tasks", id+".json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var t Task
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("decode task %s: %w", id, err)
	}
	return &t, nil
}

func (s *FileStore) List() ([]*Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(filepath.Join(s.dir, "tasks"))
	if err != nil {
		return nil, err
	}
	out := make([]*Task, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, "tasks", e.Name()))
		if err != nil {
			continue
		}
		var t Task
		if err := json.Unmarshal(data, &t); err != nil {
			continue
		}
		out = append(out, &t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// BaselineKey normalizes the repository identity so two spellings of the same
// path share a baseline instead of silently forking it.
func BaselineKey(repo string) string {
	p := filepath.ToSlash(filepath.Clean(repo))
	sum := sha256.Sum256([]byte(p))
	return hex.EncodeToString(sum[:8])
}

func (s *FileStore) SaveBaseline(repoKey string, findings []vuln.Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "baselines", BaselineKey(repoKey)+".json")
	return writeJSONAtomic(path, struct {
		Repo     string         `json:"repo"`
		Findings []vuln.Finding `json:"findings"`
	}{Repo: repoKey, Findings: findings})
}

func (s *FileStore) LoadBaseline(repoKey string) ([]vuln.Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	path := filepath.Join(s.dir, "baselines", BaselineKey(repoKey)+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var b struct {
		Findings []vuln.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	return b.Findings, nil
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func NewID(prefix string) string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return prefix + "_fallback"
	}
	return prefix + "_" + hex.EncodeToString(buf)
}
