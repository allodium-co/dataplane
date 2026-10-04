package executor

// fakeK8s is a configurable k8sAPI fake for tests that need canned responses
// per call, rather than recordingK8s's fixed 404/201/nil-always. Every call is
// still recorded (paths, POST bodies) so tests can assert both what the
// executor sent and how it reacted to a scripted response.

import "context"

// fakeGetResp is a canned response for one GET path.
type fakeGetResp struct {
	body   []byte
	status int
	err    error
}

// fakePostResp is a canned response for one Post call.
type fakePostResp struct {
	status int
	err    error
}

type fakeK8s struct {
	// getByPath maps an exact request path to a canned response. A path not
	// present here falls back to getDefault, so a single-path test can skip
	// getByPath entirely and just set getDefault.
	getByPath  map[string]fakeGetResp
	getDefault fakeGetResp

	// postSeq is consumed in order, one entry per Post call regardless of path —
	// the shape a 409-then-retry test needs ("first POST returns 409, second
	// errors"). Once exhausted, Post falls back to postStatuses, then postErr,
	// then postDefault — kept for tests that only need a single scripted status
	// or a blanket error on every call.
	postSeq      []fakePostResp
	postStatuses []int
	postDefault  int
	postErr      error

	// deleteErrByPath maps an exact path to the error Delete should return for
	// it; a path not present (or a nil map) returns nil.
	deleteErrByPath map[string]error

	gets       []string
	posts      []string
	postBodies [][]byte
	deletes    []string
	patches    []string
}

func (f *fakeK8s) Get(_ context.Context, path string) ([]byte, int, error) {
	f.gets = append(f.gets, path)
	if r, ok := f.getByPath[path]; ok {
		return r.body, r.status, r.err
	}
	return f.getDefault.body, f.getDefault.status, f.getDefault.err
}

func (f *fakeK8s) Post(_ context.Context, path string, body []byte) (int, error) {
	f.posts = append(f.posts, path)
	f.postBodies = append(f.postBodies, body)
	if len(f.postSeq) > 0 {
		r := f.postSeq[0]
		f.postSeq = f.postSeq[1:]
		return r.status, r.err
	}
	if f.postErr != nil {
		return 0, f.postErr
	}
	if len(f.postStatuses) > 0 {
		s := f.postStatuses[0]
		f.postStatuses = f.postStatuses[1:]
		return s, nil
	}
	return f.postDefault, nil
}

func (f *fakeK8s) Delete(_ context.Context, path string) error {
	f.deletes = append(f.deletes, path)
	if err, ok := f.deleteErrByPath[path]; ok {
		return err
	}
	return nil
}

func (f *fakeK8s) Patch(_ context.Context, path string, _ []byte) error {
	f.patches = append(f.patches, path)
	return nil
}
