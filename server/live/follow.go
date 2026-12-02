package live

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-message-box-server/pkg/livesocket"
	"github.com/ipfs/go-cid"

	"github.com/shruggr/skein/gohost/chain"
	"github.com/shruggr/skein/gohost/deliver"
	"github.com/shruggr/skein/gohost/pool"
)

// inPrefix: the names of the app's `in` facts.
const inPrefix = "messagebox/in/"

// key: a followed room — the instance and the fact name.
type key struct{ handle, name string }

// follower: one followed room (the pattern of gohost/deliver, committing nothing). It lives while at
// least one socket of its instance has the room joined. Its marker is read and written by its own
// loop only (and set before it is shared).
type follower struct {
	k         key
	recipient string // hex: the room's key
	reg       *livesocket.Registry
	marker    any // the place of the last row pushed ({s, i, thread}), nil: from the first

	refs           int  // under Service.mu
	running, again bool // under Service.mu
}

// Notices: the service's part of the host's one notice sink (host.Config.Notices). A wake-up only:
// an `emit` of a followed room's fact name wakes that room's follower; a `failed` notice wakes every
// follower of that handle (the kernel may have dropped emits of saves that did commit). Never blocks,
// never calls the pool.
func (s *Service) Notices(handle string, ns []pool.Notice) {
	s.mu.Lock()
	if s.closed || s.byHandle[handle] == 0 {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	var names []string
	all := false
	for _, n := range ns {
		switch n.Op {
		case "failed":
			all = true
		case "emit":
			e, err := chain.DecodeEmit(n.V)
			if err == nil && strings.HasPrefix(e.Address, inPrefix) {
				names = append(names, e.Address)
			}
		}
	}
	if !all && len(names) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if all {
		for k, f := range s.fs {
			if k.handle == handle {
				s.wakeLocked(f)
			}
		}
		return
	}
	for _, name := range names {
		if f := s.fs[key{handle, name}]; f != nil {
			s.wakeLocked(f)
		}
	}
}

// wakeLocked: run f's loop, or have it run once more. Under s.mu.
func (s *Service) wakeLocked(f *follower) {
	if s.closed {
		return
	}
	if f.running {
		f.again = true
		return
	}
	f.running = true
	s.wg.Add(1)
	go s.loop(f)
}

func (s *Service) loop(f *follower) {
	defer s.wg.Done()
	for {
		if err := s.drain(f); err != nil && s.ctx.Err() == nil {
			s.log.Warn("live: a room's events not read", "handle", f.k.handle, "name", f.k.name, "error", err)
		}
		s.mu.Lock()
		if f.again && !s.closed {
			f.again = false
			s.mu.Unlock()
			continue
		}
		f.running = false
		s.mu.Unlock()
		return
	}
}

// follow: the room (handle, FactName(identity, box)) is followed once more; a new follower's marker
// is the room's latest event now (none: from the first).
func (s *Service) follow(handle, identity, box string, reg *livesocket.Registry) (key, error) {
	k := key{handle, FactName(identity, box)}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return k, errors.New("live: closed")
	}
	if f := s.fs[k]; f != nil {
		f.refs++
		s.mu.Unlock()
		return k, nil
	}
	s.mu.Unlock()
	rows, err := s.page(handle, map[string]any{"name": k.name, "latest": true})
	if err != nil {
		return k, err
	}
	var marker any
	if len(rows) > 0 {
		marker = rows[len(rows)-1].place
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.fs[k]; f != nil { // another socket made it meanwhile
		f.refs++
		return k, nil
	}
	s.fs[k] = &follower{k: k, recipient: identity, reg: reg, marker: marker, refs: 1}
	s.byHandle[handle]++
	return k, nil
}

// unfollow: one socket less on k; the last one ends the follower (a running loop finishes its read).
func (s *Service) unfollow(k key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fs[k]
	if f == nil {
		return
	}
	if f.refs--; f.refs > 0 {
		return
	}
	delete(s.fs, k)
	if s.byHandle[k.handle]--; s.byHandle[k.handle] <= 0 {
		delete(s.byHandle, k.handle)
	}
}

// row: one `events` row as the kernel answers it.
type row struct {
	place  any
	id     cid.Cid
	record map[string]any
}

// page: one `events` read on a view of handle.
func (s *Service) page(handle string, q map[string]any) ([]row, error) {
	var rows []row
	err := s.h.Pool().View(s.ctx, handle, func(c *pool.Call) error {
		r, err := c.Op("events", q)
		if err != nil {
			return err
		}
		if r.Error != "" {
			return fmt.Errorf("events: %s", r.Error)
		}
		v, err := r.Value()
		if err != nil {
			return err
		}
		list, ok := v.([]any)
		if !ok {
			return fmt.Errorf("events: not a list: %T", v)
		}
		for _, x := range list {
			m, _ := x.(map[string]any)
			id, okc := m["cid"].(cid.Cid)
			rec, okr := m["record"].(map[string]any)
			if m["place"] == nil || !okc || !okr {
				return errors.New("events: a row that is not {name, place, cid, record}")
			}
			rows = append(rows, row{place: m["place"], id: id, record: rec})
		}
		return nil
	})
	return rows, err
}

// drain: every row of f's room after its marker, page by page, each pushed in index order.
func (s *Service) drain(f *follower) error {
	for {
		q := map[string]any{"name": f.k.name, "limit": deliver.DefaultPage}
		if f.marker != nil {
			q["after"] = f.marker
		}
		rows, err := s.page(f.k.handle, q)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if err := s.push(f, r); err != nil {
				s.log.Warn("live: a message not pushed", "handle", f.k.handle, "id", r.id.String(), "error", err)
			}
			f.marker = r.place
		}
		if len(rows) < deliver.DefaultPage {
			return nil
		}
	}
}

// push: an `in` fact to the sockets that joined its room, as sendMessage-<recipient>-<box>
// {sender, messageId, body} (livesocket.Registry.Deliver).
func (s *Service) push(f *follower, r row) error {
	sender, _ := r.record["sender"].([]byte)
	recipient, _ := r.record["recipient"].([]byte)
	box, _ := r.record["box"].(string)
	body, okb := r.record["body"].(cid.Cid)
	if len(sender) == 0 || hex.EncodeToString(recipient) != f.recipient || box == "" || !okb {
		return errors.New("not an in fact of this room")
	}
	v, err := s.h.Store().View(f.k.handle)
	if err != nil {
		return err
	}
	block, ok, err := v.Get(body.Bytes())
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the body block %s is not held", body)
	}
	text, err := BodyText(block)
	if err != nil {
		return err
	}
	f.reg.Deliver(s.ctx, hex.EncodeToString(sender), f.recipient, box, r.id.String(), text)
	return nil
}
