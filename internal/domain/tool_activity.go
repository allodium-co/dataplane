package domain

import "time"

// ToolSessionActivity is what the data plane observed of one running tool
// session's use, which the agent stops the session by once it has gone
// unused for its idle timeout. It holds times and one bit, never what the
// session was used for, and none of it leaves the data plane: the control
// plane only learns that the session stopped, and why, as a fixed reason.
type ToolSessionActivity struct {
	// StartedAt is when the session's pod was created, so a session that is
	// never used is still stopped once its timeout has passed since it
	// started.
	StartedAt time.Time
	// LastActive is the latest of the gateway's last request to the session
	// and the last time its kernel was seen running a cell. Zero means
	// neither has happened.
	LastActive time.Time
	// Busy is whether the session's kernel is running a cell now. A busy
	// session is in use however long ago its last request was.
	Busy bool
}
