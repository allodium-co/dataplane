package executor

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"slices"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	// gatewayMachineStatusPath is where each gateway pod's verifier answers
	// with its public signing keys and when it last accepted each service
	// account's secret.
	gatewayMachineStatusPath = "/v1/machine-status"
	// maxGatewayMachineStatusBytes caps one gateway pod's answer: at most a
	// few keys, and one client ID, time and IP per service account.
	maxGatewayMachineStatusBytes = 1 << 20
)

var errNoGatewayMachineStatus = errors.New("no ready gateway pod answered with its machine status")

// gatewayMachineAnswer is one gateway pod's answer. It is decoded straight
// into the contract's types, so a member the contract does not have, a
// private key's "d" included, is dropped on decode and never goes further.
type gatewayMachineAnswer struct {
	Keys            *clusterspec.JWKS                  `json:"keys"`
	ServiceAccounts []clusterspec.ServiceAccountStatus `json:"serviceAccounts"`
}

// GatewayMachineStatus reads the machine status of every ready gateway pod
// and merges it. A pod that does not answer is skipped with a warning rather
// than failing the reading: every pod signs with the keys of the same Secret,
// so one pod's keys are all of them, and last use is best effort, kept by the
// control plane at its latest. Only when no pod answers is it an error. A
// data plane without the gateway has no machine path, so it reads nothing
// and reports no keys and no use.
func (e *Executor) GatewayMachineStatus(ctx context.Context) (domain.GatewayMachineStatus, error) {
	if e.cfg.GatewayActivityPort == 0 {
		return domain.GatewayMachineStatus{}, nil
	}
	pods, err := e.listGatewayPods(ctx)
	if err != nil {
		return domain.GatewayMachineStatus{}, err
	}
	answers := e.readGatewayMachineStatuses(ctx, pods)
	if len(answers) == 0 {
		return domain.GatewayMachineStatus{}, errNoGatewayMachineStatus
	}
	return domain.GatewayMachineStatus{
		Keys:            mergeGatewayKeys(answers),
		ServiceAccounts: mergeServiceAccountUse(answers),
	}, nil
}

// readGatewayMachineStatuses is the answer of each serving gateway pod that
// gives one.
func (e *Executor) readGatewayMachineStatuses(ctx context.Context, pods []pod) []gatewayMachineAnswer {
	var answers []gatewayMachineAnswer
	for _, p := range pods {
		ip := net.ParseIP(p.Status.PodIP)
		if !p.serving() || ip == nil {
			continue
		}
		answer, err := e.readGatewayMachineStatus(ctx, ip.String())
		if err != nil {
			slog.Warn("gateway machine status: a gateway pod did not answer, reading the others", "pod", p.Metadata.Name, "err", err)
			continue
		}
		answers = append(answers, answer)
	}
	return answers
}

// readGatewayMachineStatus reads one pod. Anything but a 200 whose body is
// one JSON object of the answer's shape, at most
// maxGatewayMachineStatusBytes, is an error that never quotes the body.
func (e *Executor) readGatewayMachineStatus(ctx context.Context, ip string) (gatewayMachineAnswer, error) {
	var answer *gatewayMachineAnswer
	url := activityURL(ip, e.cfg.GatewayActivityPort, gatewayMachineStatusPath)
	if err := e.getActivity(ctx, url, maxGatewayMachineStatusBytes, &answer); err != nil {
		return gatewayMachineAnswer{}, err
	}
	if answer == nil {
		return gatewayMachineAnswer{}, errActivityUndecodable
	}
	return *answer, nil
}

// mergeGatewayKeys is every key the pods reported, once per kid and sorted
// by it, so the status does not change with the order pods answer in. A set
// larger than the contract allows keeps its first MaxGatewayKeys keys, and a
// set that fails the contract's Validate is dropped whole: the control plane
// registers what it receives with the identity provider, and nil leaves the
// last reported keys in place.
func mergeGatewayKeys(answers []gatewayMachineAnswer) *clusterspec.JWKS {
	byKid := gatewayKeysByKid(answers)
	if len(byKid) == 0 {
		return nil
	}
	kids := slices.Sorted(maps.Keys(byKid))
	if len(kids) > clusterspec.MaxGatewayKeys {
		slog.Warn("gateway machine status: the gateway reported more keys than are allowed, keeping the first by kid",
			"keys", len(kids), "kept", clusterspec.MaxGatewayKeys)
		kids = kids[:clusterspec.MaxGatewayKeys]
	}
	set := &clusterspec.JWKS{Keys: make([]clusterspec.JWK, 0, len(kids))}
	for _, kid := range kids {
		set.Keys = append(set.Keys, byKid[kid])
	}
	if err := set.Validate(); err != nil {
		slog.Warn("gateway machine status: the gateway's keys are not a valid key set, reporting none", "err", err)
		return nil
	}
	return set
}

// gatewayKeysByKid is the first key each kid was reported with.
func gatewayKeysByKid(answers []gatewayMachineAnswer) map[string]clusterspec.JWK {
	byKid := map[string]clusterspec.JWK{}
	for _, a := range answers {
		if a.Keys == nil {
			continue
		}
		for _, k := range a.Keys.Keys {
			if _, seen := byKid[k.Kid]; !seen {
				byKid[k.Kid] = k
			}
		}
	}
	return byKid
}

// mergeServiceAccountUse is the latest use any pod saw of each account, with
// that use's IP, sorted by client ID. An entry that fails the contract's
// Validate is skipped, since the control plane would refuse it.
func mergeServiceAccountUse(answers []gatewayMachineAnswer) []clusterspec.ServiceAccountStatus {
	latestUse := domain.ServiceAccountUse{}
	for _, a := range answers {
		for _, u := range a.ServiceAccounts {
			if err := u.Validate(); err != nil {
				slog.Warn("gateway machine status: skipping a service account's last use", "err", err)
				continue
			}
			latestUse.Observe(u)
		}
	}
	return latestUse.Sorted()
}
