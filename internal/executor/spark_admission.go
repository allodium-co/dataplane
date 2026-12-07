package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	// sparkAdmissionPath is where each gateway pod's verifier answers
	// whether a Spark cluster may start: Spark is switched on and no row or
	// column rule exists in any catalog.
	sparkAdmissionPath = "/v1/spark-admission"
	// maxSparkAdmissionBytes caps the answer, one boolean field.
	maxSparkAdmissionBytes = 128
)

var (
	// errSparkNotAdmitted is every refusal of a start on the gateway's
	// answer. Its text is the one message the control plane gets for any
	// Spark refusal, so it cannot tell rules in use from Spark switched off,
	// or from a gateway that could not be asked; the reason is only logged.
	// It is not domain.ErrSparkUnavailable: an answer refuses a start, and
	// never stops a cluster that is already running.
	errSparkNotAdmitted      error = sparkNotAdmittedError{}
	errNoGatewayForAdmission       = errors.New("no ready gateway pod to ask for Spark admission")
	errSparkAdmissionAnswer        = errors.New(`the answer is not exactly {"allowed":<bool>}`)
)

// sparkNotAdmittedError is errSparkNotAdmitted: a type of its own, so it
// never matches domain.ErrSparkUnavailable, with the same text.
type sparkNotAdmittedError struct{}

func (sparkNotAdmittedError) Error() string { return domain.SparkUnavailableMessage }

// sparkAdmission decides whether a Spark cluster may start now: the
// executor's admitSpark when set, otherwise the gateway's answer.
func (e *Executor) sparkAdmission(ctx context.Context) error {
	if e.admitSpark != nil {
		return e.admitSpark(ctx)
	}
	return e.gatewaySparkAdmission(ctx)
}

// gatewaySparkAdmission admits a start only when a ready gateway pod answers
// that Spark is allowed. The gateway is where the rules are, so it is the
// one that knows whether any exists; anything short of a clear yes, a
// gateway that cannot be asked included, refuses, since a cluster started
// beside a rule would hold a key that reads past it.
func (e *Executor) gatewaySparkAdmission(ctx context.Context) error {
	allowed, err := e.askGatewaySparkAdmission(ctx)
	if err != nil {
		slog.Warn("spark clusters: cannot ask the gateway for admission, refusing the start", "err", err)
		return errSparkNotAdmitted
	}
	if !allowed {
		slog.Info("spark clusters: the gateway does not admit Spark, refusing the start")
		return errSparkNotAdmitted
	}
	return nil
}

// askGatewaySparkAdmission is the answer of the first ready gateway pod that
// gives one. A pod that fails to answer is passed over for the next, so one
// replica restarting does not refuse a start the others would admit.
func (e *Executor) askGatewaySparkAdmission(ctx context.Context) (bool, error) {
	if e.cfg.GatewayActivityPort == 0 {
		return false, errNoGatewayActivityPort
	}
	pods, err := e.listGatewayPods(ctx)
	if err != nil {
		return false, err
	}
	var errs []error
	for _, p := range pods {
		ip := net.ParseIP(p.Status.PodIP)
		if !p.serving() || ip == nil {
			continue
		}
		allowed, err := e.readSparkAdmission(ctx, ip.String())
		if err == nil {
			return allowed, nil
		}
		errs = append(errs, fmt.Errorf("gateway pod %s: %w", p.Metadata.Name, err))
	}
	if len(errs) == 0 {
		return false, errNoGatewayForAdmission
	}
	return false, errors.Join(errs...)
}

// readSparkAdmission asks one gateway pod. Only a 200 whose body is the one
// JSON object {"allowed":<bool>}, at most maxSparkAdmissionBytes, is an
// answer; the error for anything else never quotes the body.
func (e *Executor) readSparkAdmission(ctx context.Context, ip string) (bool, error) {
	var raw json.RawMessage
	if err := e.getActivity(ctx, activityURL(ip, e.cfg.GatewayActivityPort, sparkAdmissionPath), maxSparkAdmissionBytes, &raw); err != nil {
		return false, err
	}
	return decodeSparkAdmission(raw)
}

// decodeSparkAdmission reads {"allowed":<bool>}, refusing any other field
// and a missing or non-boolean allowed: an answer the agent does not fully
// understand is no answer.
func decodeSparkAdmission(raw []byte) (bool, error) {
	var answer struct {
		Allowed *bool `json:"allowed"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&answer) != nil || answer.Allowed == nil {
		return false, errSparkAdmissionAnswer
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return false, errSparkAdmissionAnswer
	}
	return *answer.Allowed, nil
}
