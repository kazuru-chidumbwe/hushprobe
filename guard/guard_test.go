package guard

import (
	"errors"
	"testing"

	"github.com/gmrtd/gmrtd/document"
)

func TestRequire(t *testing.T) {
	boom := errors.New("6A80")
	cases := []struct {
		name    string
		session *document.Session
		mechs   []Mechanism
		wantErr bool
	}{
		{"no session", nil, []Mechanism{PACE}, true},
		{"clean session", &document.Session{}, []Mechanism{PACE, CA, AA}, false},
		{"PACE error", &document.Session{PaceErr: boom}, []Mechanism{PACE}, true},
		{"BAC error counts as access-control failure", &document.Session{BacErr: boom}, []Mechanism{PACE}, true},
		{"CA error", &document.Session{ChipAuthErr: boom}, []Mechanism{CA}, true},
		{"AA error", &document.Session{ActiveAuthErr: boom}, []Mechanism{AA}, true},
		{"AA error not checked when only PACE required", &document.Session{ActiveAuthErr: boom}, []Mechanism{PACE}, false},
		{"nothing required", &document.Session{PaceErr: boom}, nil, false},
	}
	for _, c := range cases {
		err := Require(c.session, c.mechs...)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, want error %v", c.name, err, c.wantErr)
		}
		if err != nil && !errors.Is(err, ErrRecordedFailure) {
			t.Errorf("%s: %v does not wrap ErrRecordedFailure", c.name, err)
		}
	}
}

func TestRequireUnknownMechanism(t *testing.T) {
	err := Require(&document.Session{}, Mechanism("XX"))
	if err == nil {
		t.Fatal("unknown mechanism accepted")
	}
	if errors.Is(err, ErrRecordedFailure) {
		t.Fatal("an unknown mechanism is a programming error, not a recorded failure")
	}
}
