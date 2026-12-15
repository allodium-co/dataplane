package releaseverifier

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const (
	PlatformStateResource   = "platformstates"
	PlatformStateObjectName = "platform"
)

type InstalledReleaseReader interface {
	InstalledRelease(ctx context.Context) (InstalledRelease, bool, error)
}

type K8sInstalledReleaseReader struct {
	client    *k8sclient.Client
	namespace string
}

func NewK8sInstalledReleaseReader(client *k8sclient.Client, namespace string) *K8sInstalledReleaseReader {
	return &K8sInstalledReleaseReader{client: client, namespace: namespace}
}

func (r *K8sInstalledReleaseReader) InstalledRelease(ctx context.Context) (InstalledRelease, bool, error) {
	path := "/apis/" + APIVersion + "/namespaces/" + url.PathEscape(r.namespace) + "/" + PlatformStateResource + "/" + PlatformStateObjectName
	body, status, err := r.client.Get(ctx, path)
	if err != nil {
		return InstalledRelease{}, false, fmt.Errorf("get platform state: %w", err)
	}
	switch status {
	case http.StatusOK:
		return decodeInstalledRelease(body)
	case http.StatusNotFound, http.StatusForbidden:
		return InstalledRelease{}, false, nil
	default:
		return InstalledRelease{}, false, fmt.Errorf("get platform state: HTTP %d", status)
	}
}

func decodeInstalledRelease(body []byte) (InstalledRelease, bool, error) {
	var state struct {
		Status struct {
			Applied *InstalledRelease `json:"applied"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &state); err != nil {
		return InstalledRelease{}, false, fmt.Errorf("decode platform state: %w", err)
	}
	if state.Status.Applied == nil {
		return InstalledRelease{}, false, nil
	}
	return *state.Status.Applied, true, nil
}

func (v *Verifier) installedPromotions(ctx context.Context) []verifiedReleasePromotion {
	if v.cfg.Installed == nil || v.repo == nil {
		return nil
	}
	installed, found, err := v.cfg.Installed.InstalledRelease(ctx)
	if err != nil {
		slog.Warn("release verifier could not read the installed release", "err", err)
	}
	if err != nil || !found {
		return nil
	}
	promotion, err := v.verifyInstalled(ctx, installed)
	if err != nil {
		slog.Warn("release verifier does not list the images of the installed release", "version", installed.Version, "err", err)
		return nil
	}
	return []verifiedReleasePromotion{promotion}
}

func (v *Verifier) verifyInstalled(ctx context.Context, installed InstalledRelease) (verifiedReleasePromotion, error) {
	path, err := release.TargetPath(v.cfg.Channel, installed.Version)
	if err != nil {
		return verifiedReleasePromotion{}, err
	}
	req := v.buildTrustRequest()
	req.TargetPath = path
	req.RunningVersion = installed.Version
	req.RunningSequence = installed.Sequence
	req.State.LastSeenSequence = 0
	req.State.LastSeenDigest = ""
	req.State.InstalledManifest = nil
	res, err := releasetrust.Verify(ctx, v.repo, req)
	if err != nil {
		return verifiedReleasePromotion{}, err
	}
	if res.Digest != installed.Digest {
		return verifiedReleasePromotion{}, fmt.Errorf("the feed serves digest %s, not the installed %s", res.Digest, installed.Digest)
	}
	pollCfg, err := v.resolvePollConfig(ctx)
	if err != nil {
		return verifiedReleasePromotion{}, err
	}
	rendered, err := v.renderIfNeeded(ctx, res.Manifest, pollCfg.Render)
	if err != nil {
		return verifiedReleasePromotion{}, err
	}
	return verifiedReleasePromotion{
		manifest:      res.Manifest,
		digest:        res.Digest,
		rendered:      rendered,
		decision:      PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true},
		decisionReady: true,
	}, nil
}
