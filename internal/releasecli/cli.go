package releasecli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"golang.org/x/term"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usageText = `usage: allodium-release <command> [flags]

commands:
  root init        initialize a new TUF repository with 1.root.json
  root rotate      rotate keys or thresholds and write <N+1>.root.json
  root revoke      revoke a release manifest (revocations.json) or revoke a key from a role
  add-release      wrap a release manifest, submit to Sigsum, and update targets metadata
  sign             sign root, targets, snapshot, timestamp, or revocations (hardware token required unless the root is marked dev or staging)
  hold             sign a single-key hold on a manifest digest
  verify           verify the TUF chain, manifest digests, Sigsum proofs, revocations, and holds
  diff             show release changes and CI provenance evidence before signing
  key              inspect, export, or generate PIV keys and dev or staging software keys

Run 'allodium-release <command> -h' for flags.
`

type CLIDeps struct {
	SignerOpener SignerOpener
	PIV          PIVBackend
	Sigsum       SigsumSubmitter
	Now          func() time.Time
	Stdout       io.Writer
	Stderr       io.Writer
}

type cliCommandFunc func(ctx context.Context, args []string, deps CLIDeps) int

var cliCommands = map[string]cliCommandFunc{
	"root":        func(_ context.Context, args []string, deps CLIDeps) int { return runRootCommand(args, deps) },
	"add-release": runAddReleaseCommand,
	"sign":        func(_ context.Context, args []string, deps CLIDeps) int { return runSignCommand(args, deps) },
	"hold":        func(_ context.Context, args []string, deps CLIDeps) int { return runHoldCommand(args, deps) },
	"verify":      func(_ context.Context, args []string, deps CLIDeps) int { return runVerifyCommand(args, deps) },
	"diff":        func(_ context.Context, args []string, deps CLIDeps) int { return runDiffCommand(args, deps) },
	"key":         func(_ context.Context, args []string, deps CLIDeps) int { return runKeyCommand(args, deps) },
}

func DefaultCLIDeps() CLIDeps {
	backend := defaultPIVBackend()
	opener := &DefaultSignerOpener{
		PIV:       backend,
		PINPrompt: terminalPINPrompt,
	}
	return CLIDeps{
		SignerOpener: opener,
		PIV:          backend,
		Sigsum:       LiveSigsumSubmitter{},
		Now:          func() time.Time { return time.Now().UTC().Truncate(time.Second) },
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
	}
}

func terminalPINPrompt(reader string) (string, error) {
	_, _ = fmt.Fprintf(os.Stderr, "Enter PIV PIN for %s: ", reader)
	fd := int(os.Stdin.Fd())
	raw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read PIN: %w", err)
	}
	return string(raw), nil
}

func RunCLI(ctx context.Context, args []string) int {
	return RunCLIWithDeps(ctx, args, DefaultCLIDeps())
}

func RunCLIWithDeps(ctx context.Context, args []string, deps CLIDeps) int {
	deps = normalizeCLIDeps(deps)
	if len(args) == 0 {
		_, _ = io.WriteString(deps.Stderr, usageText)
		return exitUsage
	}
	if cmd, ok := cliCommands[args[0]]; ok {
		return cmd(ctx, args[1:], deps)
	}
	if isHelpArg(args[0]) {
		_, _ = io.WriteString(deps.Stdout, usageText)
		return exitOK
	}
	_, _ = fmt.Fprintf(deps.Stderr, "unknown command %q\n\n%s", args[0], usageText)
	return exitUsage
}

func normalizeCLIDeps(deps CLIDeps) CLIDeps {
	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	}
	return deps
}

func runRootCommand(args []string, deps CLIDeps) int {
	if len(args) == 0 {
		_, _ = io.WriteString(deps.Stderr, "usage: allodium-release root <init|rotate|revoke> [flags]\n")
		return exitUsage
	}
	switch args[0] {
	case "init":
		return runRootInit(args[1:], deps)
	case "rotate":
		return runRootRotate(args[1:], deps)
	case "revoke":
		return runRootRevoke(args[1:], deps)
	case "-h", "-help", "--help", "help":
		_, _ = io.WriteString(deps.Stdout, "usage: allodium-release root <init|rotate|revoke> [flags]\n")
		return exitOK
	default:
		_, _ = fmt.Fprintf(deps.Stderr, "unknown root subcommand %q (want init, rotate, or revoke)\n", args[0])
		return exitUsage
	}
}

func runRootInit(args []string, deps CLIDeps) int {
	fs := newFlagSet("root init", "Initialize a TUF repository with 1.root.json.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	var rootSpecs, targetsSpecs, snapshotSpecs, timestampSpecs, signSpecs stringSliceFlag
	fs.Var(&rootSpecs, "root-key", "root key spec (repeatable: pub:<pem>, piv:..., file:<pem>)")
	rootThreshold := fs.Int("root-threshold", 2, "signature threshold for root (minimum 2)")
	fs.Var(&targetsSpecs, "targets-key", "targets key spec (repeatable: pub:<pem>, piv:..., file:<pem>)")
	targetsThreshold := fs.Int("targets-threshold", 2, "signature threshold for targets (minimum 2)")
	fs.Var(&snapshotSpecs, "snapshot-key", "snapshot key spec (repeatable)")
	snapshotThreshold := fs.Int("snapshot-threshold", 1, "signature threshold for snapshot")
	fs.Var(&timestampSpecs, "timestamp-key", "timestamp key spec (repeatable)")
	timestampThreshold := fs.Int("timestamp-threshold", 1, "signature threshold for timestamp")
	expiresDays := fs.Int("expires-days", DefaultRootExpiryDays, "days until root expires")
	sigsumMode := fs.String("sigsum-mode", string(releasetrust.LogProofRequired), "Sigsum proof mode embedded in root (required or warn)")
	sigsumPolicyFile := fs.String("sigsum-policy", "", "path to Sigsum policy file to embed in root")
	sigsumSubmitKeyFile := fs.String("sigsum-submit-key", "", "path to OpenSSH Ed25519 submitter public keys file")
	environment := fs.String("environment", string(releasetrust.RootEnvironmentProduction), "environment stamped into root (production, staging or dev); only staging and dev accept software signing keys, for every role")
	fs.Var(&signSpecs, "sign-key", "key spec to sign 1.root.json immediately (repeatable; file:<pem> only with --environment staging or dev)")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" {
		return failUsage(deps.Stderr, "--repo is required")
	}
	opts, closeSigners, err := buildRootInitOptions(deps, *repoDir, roleInitSpecGroups{
		root: rootSpecs, targets: targetsSpecs, snapshot: snapshotSpecs, timestamp: timestampSpecs,
	}, roleInitThresholds{
		root: *rootThreshold, targets: *targetsThreshold, snapshot: *snapshotThreshold, timestamp: *timestampThreshold,
	}, *expiresDays, *sigsumMode, *sigsumPolicyFile, *sigsumSubmitKeyFile, *environment, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeSigners()
	res, err := InitRoot(opts)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Initialized %s (v%d)\nSHA-256: %s\nSignatures: %d/%d\n", res.Path, res.Version, res.SHA256, res.Signatures, res.Threshold)
	return exitOK
}

type roleInitSpecGroups struct {
	root      []string
	targets   []string
	snapshot  []string
	timestamp []string
}

type roleInitThresholds struct {
	root      int
	targets   int
	snapshot  int
	timestamp int
}

func buildRootInitOptions(
	deps CLIDeps,
	repoDir string,
	specs roleInitSpecGroups,
	thresholds roleInitThresholds,
	expiresDays int,
	sigsumMode, sigsumPolicyFile, sigsumSubmitKeyFile, environment string,
	signSpecs []string,
) (RootInitOptions, func(), error) {
	noop := func() {}
	env, err := releasetrust.ParseRootEnvironment(environment)
	if err != nil {
		return RootInitOptions{}, noop, fmt.Errorf("invalid --environment: %w", err)
	}
	loaded, err := loadRoleKeySets(deps.SignerOpener, specs)
	if err != nil {
		return RootInitOptions{}, noop, err
	}
	sigsumCfg, err := loadInitSigsumConfig(sigsumMode, sigsumPolicyFile, sigsumSubmitKeyFile)
	if err != nil {
		return RootInitOptions{}, noop, err
	}
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return RootInitOptions{}, noop, err
	}
	return RootInitOptions{
		RepoDir:            repoDir,
		RootKeys:           loaded[metadata.ROOT],
		RootThreshold:      thresholds.root,
		TargetsKeys:        loaded[metadata.TARGETS],
		TargetsThreshold:   thresholds.targets,
		SnapshotKeys:       loaded[metadata.SNAPSHOT],
		SnapshotThreshold:  thresholds.snapshot,
		TimestampKeys:      loaded[metadata.TIMESTAMP],
		TimestampThreshold: thresholds.timestamp,
		ExpiresDays:        expiresDays,
		Sigsum:             sigsumCfg,
		Environment:        env,
		Signers:            signers,
		Now:                deps.Now(),
	}, closeFn, nil
}

func loadRoleKeySets(opener SignerOpener, specs roleInitSpecGroups) (map[string][]*metadata.Key, error) {
	groups := []struct {
		role  string
		specs []string
	}{
		{metadata.ROOT, specs.root},
		{metadata.TARGETS, specs.targets},
		{metadata.SNAPSHOT, specs.snapshot},
		{metadata.TIMESTAMP, specs.timestamp},
	}
	out := make(map[string][]*metadata.Key, len(groups))
	for _, g := range groups {
		keys, err := loadPublicKeys(opener, g.specs)
		if err != nil {
			return nil, fmt.Errorf("%s keys: %w", g.role, err)
		}
		out[g.role] = keys
	}
	return out, nil
}

func runRootRotate(args []string, deps CLIDeps) int {
	fs := newFlagSet("root rotate", "Rotate keys, thresholds, Sigsum policy, or environment into <N+1>.root.json.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	var addSpecs, removeSpecs, thresholdSpecs, signSpecs stringSliceFlag
	fs.Var(&addSpecs, "add-key", "add key as <role>:<key-spec> (repeatable)")
	fs.Var(&removeSpecs, "remove-key", "remove key as <role>:<key-id> (repeatable)")
	fs.Var(&thresholdSpecs, "threshold", "set role threshold as <role>:<n> (repeatable)")
	expiresDays := fs.Int("expires-days", DefaultRootExpiryDays, "days until new root expires")
	sigsumMode := fs.String("sigsum-mode", "", "updated Sigsum proof mode (required or warn)")
	sigsumPolicyFile := fs.String("sigsum-policy", "", "updated Sigsum policy file")
	sigsumSubmitKeyFile := fs.String("sigsum-submit-key", "", "updated Sigsum submitter public keys file")
	environment := fs.String("environment", "", "updated environment (production, staging or dev; empty keeps the current one); a marked root can only be tightened")
	fs.Var(&signSpecs, "sign-key", "key spec to sign the new root immediately (repeatable; file:<pem> only when the new root is marked dev or staging)")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" {
		return failUsage(deps.Stderr, "--repo is required")
	}
	opts, closeSigners, err := buildRootRotateOptions(deps, *repoDir, addSpecs, removeSpecs, thresholdSpecs, *expiresDays, *sigsumMode, *sigsumPolicyFile, *sigsumSubmitKeyFile, *environment, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeSigners()
	res, err := RotateRoot(opts)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	printWarnings(deps.Stderr, res.Warnings)
	_, _ = fmt.Fprintf(deps.Stdout, "Rotated root to %s (v%d)\nSHA-256: %s\nSignatures: %d/%d\n", res.Path, res.Version, res.SHA256, res.Signatures, res.Threshold)
	return exitOK
}

func printWarnings(w io.Writer, warnings []string) {
	for _, warning := range warnings {
		_, _ = fmt.Fprintf(w, "warning: %s\n", warning)
	}
}

func buildRootRotateOptions(
	deps CLIDeps,
	repoDir string,
	addSpecs, removeSpecs, thresholdSpecs []string,
	expiresDays int,
	sigsumMode, sigsumPolicyFile, sigsumSubmitKeyFile, environment string,
	signSpecs []string,
) (RootRotateOptions, func(), error) {
	noop := func() {}
	addMap, err := parseRoleKeySpecs(deps.SignerOpener, addSpecs)
	if err != nil {
		return RootRotateOptions{}, noop, err
	}
	removeMap, err := parseRoleValueSpecs(removeSpecs)
	if err != nil {
		return RootRotateOptions{}, noop, err
	}
	threshMap, err := parseRoleThresholdSpecs(thresholdSpecs)
	if err != nil {
		return RootRotateOptions{}, noop, err
	}
	sigsumCfg, modeOverride, err := loadRotateSigsumConfig(sigsumMode, sigsumPolicyFile, sigsumSubmitKeyFile)
	if err != nil {
		return RootRotateOptions{}, noop, err
	}
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return RootRotateOptions{}, noop, err
	}
	return RootRotateOptions{
		RepoDir:     repoDir,
		AddKeys:     addMap,
		RemoveKeys:  removeMap,
		Thresholds:  threshMap,
		ExpiresDays: expiresDays,
		SigsumMode:  modeOverride,
		Sigsum:      sigsumCfg,
		Environment: releasetrust.RootEnvironment(environment),
		Signers:     signers,
		Now:         deps.Now(),
	}, closeFn, nil
}

func runRootRevoke(args []string, deps CLIDeps) int {
	fs := newFlagSet("root revoke", "Revoke a release manifest (revocations.json), refresh revocations expiry, or revoke a key from a role.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	digestStr := fs.String("digest", "", "manifest digest to revoke (sha256:...)")
	version := fs.String("version", "", "optional manifest semver for the revocation entry")
	sequence := fs.Int64("sequence", 0, "optional manifest sequence for the revocation entry")
	minReplacement := fs.Int64("min-replacement-sequence", 0, "minimum replacement sequence allowed after revocation")
	reason := fs.String("reason", "", "human-readable revocation reason")
	allowStranded := fs.Bool("allow-stranded", false, "with --digest, revoke even when installs can then no longer reach a newer release")
	refresh := fs.Bool("refresh", false, "bump revocations.json version and expiry without adding an entry")
	role := fs.String("role", "", "role to revoke a key from (when revoking a key)")
	keyID := fs.String("key-id", "", "TUF key ID to revoke from --role")
	expiresDays := fs.Int("expires-days", 0, "override expiry in days (defaults to 30 for revocations, 365 for root key revocation)")
	var signSpecs stringSliceFlag
	fs.Var(&signSpecs, "sign-key", "root key spec to sign immediately (repeatable; file:<pem> only when the root is marked dev or staging)")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" {
		return failUsage(deps.Stderr, "--repo is required")
	}
	if *allowStranded && *digestStr == "" {
		return failUsage(deps.Stderr, "--allow-stranded requires --digest")
	}
	return dispatchRootRevoke(deps, *repoDir, *digestStr, *version, *sequence, *minReplacement, *reason, *allowStranded, *refresh, *role, *keyID, *expiresDays, signSpecs)
}

func dispatchRootRevoke(deps CLIDeps, repoDir, digestStr, version string, sequence, minReplacement int64, reason string, allowStranded, refresh bool, role, keyID string, expiresDays int, signSpecs []string) int {
	modes := countTrue(keyID != "", digestStr != "", refresh)
	if modes != 1 {
		return failUsage(deps.Stderr, "specify exactly one of --digest, --refresh, or --key-id with --role")
	}
	switch {
	case keyID != "":
		return revokeRoleKey(deps, repoDir, role, keyID, expiresDays, signSpecs)
	case refresh:
		return refreshRevocationsCmd(deps, repoDir, expiresDays, signSpecs)
	default:
		return revokeManifestDigest(deps, repoDir, digestStr, version, sequence, minReplacement, reason, allowStranded, expiresDays, signSpecs)
	}
}

func countTrue(vals ...bool) int {
	n := 0
	for _, v := range vals {
		if v {
			n++
		}
	}
	return n
}

func refreshRevocationsCmd(deps CLIDeps, repoDir string, expiresDays int, signSpecs []string) int {
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeFn()
	res, err := RefreshRevocations(repoDir, expiresDays, signers, deps.Now())
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Refreshed %s (v%d)\nSignatures: %d/%d\n", res.Path, res.Version, res.Signatures, res.Threshold)
	_, _ = io.WriteString(deps.Stdout, revocationsPublishHint)
	return exitOK
}

func revokeRoleKey(deps CLIDeps, repoDir, role, keyID string, expiresDays int, signSpecs []string) int {
	if strings.TrimSpace(role) == "" {
		return failUsage(deps.Stderr, "--role is required with --key-id")
	}
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeFn()
	res, err := RotateRoot(RootRotateOptions{
		RepoDir:     repoDir,
		RemoveKeys:  map[string][]string{role: {keyID}},
		ExpiresDays: expiresDays,
		Signers:     signers,
		Now:         deps.Now(),
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	printWarnings(deps.Stderr, res.Warnings)
	_, _ = fmt.Fprintf(deps.Stdout, "Revoked key %s from %s in %s (v%d)\nSHA-256: %s\nSignatures: %d/%d\n", keyID, role, res.Path, res.Version, res.SHA256, res.Signatures, res.Threshold)
	return exitOK
}

func revokeManifestDigest(deps CLIDeps, repoDir, digestStr, version string, sequence, minReplacement int64, reason string, allowStranded bool, expiresDays int, signSpecs []string) int {
	digest, err := release.ParseDigest(digestStr)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeFn()
	res, err := RevokeRelease(RevokeReleaseOptions{
		RepoDir:                repoDir,
		Digest:                 digest,
		Version:                version,
		Sequence:               sequence,
		MinReplacementSequence: minReplacement,
		Reason:                 reason,
		AllowStranded:          allowStranded,
		ExpiresDays:            expiresDays,
		Signers:                signers,
		Now:                    deps.Now(),
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Updated %s (v%d)\nSignatures: %d/%d\n", res.Path, res.Version, res.Signatures, res.Threshold)
	res.Stranded.report(deps.Stdout, deps.Stderr)
	_, _ = io.WriteString(deps.Stdout, revocationsPublishHint)
	return exitOK
}

func runAddReleaseCommand(ctx context.Context, args []string, deps CLIDeps) int {
	fs := newFlagSet("add-release", "Add a release manifest as a TUF target, submit its checksum to Sigsum, and optionally sign targets.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	manifestPath := fs.String("manifest", "", "path to the release manifest JSON file")
	sigsumKeyPath := fs.String("sigsum-submit-key", "", "path to the Sigsum Ed25519 submitter private key")
	sigsumDomain := fs.String("sigsum-domain", "", "optional domain for Sigsum rate-limit token")
	sigsumPolicyFile := fs.String("sigsum-policy", "", "optional Sigsum policy file override")
	expiresDays := fs.Int("expires-days", DefaultTargetsExpiryDays, "days until targets metadata expires")
	var signSpecs stringSliceFlag
	fs.Var(&signSpecs, "sign-key", "key spec to sign targets immediately (repeatable: piv:..., or file:<pem> when the root is marked dev or staging)")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" || strings.TrimSpace(*manifestPath) == "" {
		return failUsage(deps.Stderr, "--repo and --manifest are required")
	}
	return executeAddRelease(ctx, deps, *repoDir, *manifestPath, *sigsumKeyPath, *sigsumDomain, *sigsumPolicyFile, *expiresDays, signSpecs)
}

func executeAddRelease(ctx context.Context, deps CLIDeps, repoDir, manifestPath, sigsumKeyPath, sigsumDomain, sigsumPolicyFile string, expiresDays int, signSpecs []string) int {
	rawManifest, sigsumSigner, policyText, err := loadAddReleaseFiles(manifestPath, sigsumKeyPath, sigsumPolicyFile)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	signers, closeFn, err := openSigners(deps.SignerOpener, signSpecs)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer closeFn()
	res, err := AddRelease(ctx, AddReleaseOptions{
		RepoDir:      repoDir,
		RawManifest:  rawManifest,
		SigsumSubmit: deps.Sigsum,
		SigsumSigner: sigsumSigner,
		SigsumDomain: sigsumDomain,
		SigsumPolicy: policyText,
		ExpiresDays:  expiresDays,
		Signers:      signers,
		Now:          deps.Now(),
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Added release %s (seq %d)\nTarget: %s\nDigest: %s\nSigsum proof: %s\nTargets version: %d\nSignatures: %d/%d\n",
		res.Version, res.Sequence, res.TargetPath, res.ManifestDigest, res.ProofPath, res.TargetsVersion, res.Signatures, res.Threshold)
	return exitOK
}

func loadAddReleaseFiles(manifestPath, sigsumKeyPath, sigsumPolicyFile string) ([]byte, sigsumcrypto.Signer, string, error) {
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, nil, "", err
	}
	var sigsumSigner sigsumcrypto.Signer
	if strings.TrimSpace(sigsumKeyPath) != "" {
		sigsumSigner, err = LoadSigsumPrivateKey(sigsumKeyPath)
		if err != nil {
			return nil, nil, "", err
		}
	}
	if sigsumPolicyFile == "" {
		return rawManifest, sigsumSigner, "", nil
	}
	rawPol, err := os.ReadFile(sigsumPolicyFile)
	if err != nil {
		return nil, nil, "", err
	}
	return rawManifest, sigsumSigner, string(rawPol), nil
}

func runSignCommand(args []string, deps CLIDeps) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		return signHelpExit(args, deps.Stdout, deps.Stderr)
	}
	role := args[0]
	fs := newFlagSet("sign "+role, "Sign "+role+" metadata.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	keySpec := fs.String("key", "", "signing key spec (piv:...; file:<pem> only when the root is marked dev or staging)")
	expiresDays := fs.Int("expires-days", 0, "override expiry in days (used for snapshot and timestamp)")
	if code, done := parseFlags(fs, args[1:]); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" || strings.TrimSpace(*keySpec) == "" {
		return failUsage(deps.Stderr, "--repo and --key are required")
	}
	return executeSignRole(deps, role, *repoDir, *keySpec, *expiresDays)
}

func signHelpExit(args []string, stdout, stderr io.Writer) int {
	const msg = "usage: allodium-release sign <root|targets|snapshot|timestamp|revocations> --repo <dir> --key <spec> [--expires-days <n>]\n"
	if len(args) > 0 && isHelpArg(args[0]) {
		_, _ = io.WriteString(stdout, msg)
		return exitOK
	}
	_, _ = io.WriteString(stderr, msg)
	return exitUsage
}

func executeSignRole(deps CLIDeps, role, repoDir, keySpec string, expiresDays int) int {
	signer, err := deps.SignerOpener.OpenSigner(keySpec)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer func() { _ = signer.Close() }()
	res, err := SignRole(SignRoleOptions{
		RepoDir:     repoDir,
		Role:        role,
		Signer:      signer,
		ExpiresDays: expiresDays,
		Now:         deps.Now(),
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Signed %s v%d (%s)\nKey ID: %s\nSignatures: %d/%d\n", res.Role, res.Version, res.Path, res.KeyID, res.Signatures, res.Threshold)
	if res.Role == "revocations" {
		_, _ = io.WriteString(deps.Stdout, revocationsPublishHint)
	}
	return exitOK
}

func runHoldCommand(args []string, deps CLIDeps) int {
	fs := newFlagSet("hold", "Sign a single-key hold on a manifest digest.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	digestStr := fs.String("digest", "", "manifest digest to hold (sha256:...)")
	reason := fs.String("reason", "", "reason for holding the release during soak")
	keySpec := fs.String("key", "", "single root or targets key spec (piv:...; file:<pem> only when the root is marked dev or staging)")
	expiresDays := fs.Int("expires-days", DefaultHoldExpiryDays, "days until the hold expires")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" || strings.TrimSpace(*digestStr) == "" || strings.TrimSpace(*reason) == "" || strings.TrimSpace(*keySpec) == "" {
		return failUsage(deps.Stderr, "--repo, --digest, --reason, and --key are required")
	}
	return executeHold(deps, *repoDir, *digestStr, *reason, *keySpec, *expiresDays)
}

func executeHold(deps CLIDeps, repoDir, digestStr, reason, keySpec string, expiresDays int) int {
	digest, err := release.ParseDigest(digestStr)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	signer, err := deps.SignerOpener.OpenSigner(keySpec)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	defer func() { _ = signer.Close() }()
	res, err := SignHold(HoldOptions{
		RepoDir:     repoDir,
		Digest:      digest,
		Reason:      reason,
		Signer:      signer,
		ExpiresDays: expiresDays,
		Now:         deps.Now(),
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Signed hold %s\nDigest: %s\nKey ID: %s\nExpires: %s\n", res.Path, res.Digest, res.KeyID, res.Expires)
	return exitOK
}

func runVerifyCommand(args []string, deps CLIDeps) int {
	fs := newFlagSet("verify", "Verify the TUF chain, manifest digests, Sigsum proofs, revocations, and holds.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	pinnedRoot := fs.String("pinned-root", "", "path to pinned root JSON (defaults to <repo>/metadata/1.root.json)")
	minSeq := fs.Int64("min-sequence", 0, "minimum accepted manifest sequence")
	nowStr := fs.String("now", "", "override reference time in RFC 3339 format")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*repoDir) == "" {
		return failUsage(deps.Stderr, "--repo is required")
	}
	now, err := parseOptionalNow(*nowStr, deps.Now)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	res, err := VerifyRepo(VerifyOptions{
		RepoDir:        *repoDir,
		PinnedRootPath: *pinnedRoot,
		MinSequence:    *minSeq,
		Now:            now,
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	writeVerifySummary(deps.Stdout, res)
	return exitOK
}

func parseOptionalNow(nowStr string, fallback func() time.Time) (time.Time, error) {
	if nowStr == "" {
		return fallback(), nil
	}
	parsed, err := time.Parse(time.RFC3339, nowStr)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse --now: %w", err)
	}
	return parsed, nil
}

func writeVerifySummary(w io.Writer, res VerifyResult) {
	_, _ = fmt.Fprintf(w, "Verified repository: root v%d, targets v%d, snapshot v%d, timestamp v%d\n",
		res.RootVersion, res.TargetsVersion, res.SnapshotVersion, res.TimestampVersion)
	for _, r := range res.Releases {
		status := formatReleaseVerifyStatus(r)
		_, _ = fmt.Fprintf(w, "  %s seq=%d digest=%s sigsum=%s status=%s\n",
			r.Manifest.Version, r.Manifest.Sequence, r.Digest, r.ProofPath, status)
	}
}

func formatReleaseVerifyStatus(r VerifiedRelease) string {
	switch {
	case r.Revoked:
		return "REVOKED"
	case r.ActiveHold != nil:
		return "HELD (" + r.ActiveHold.Reason + ")"
	case r.SigsumWarning != "":
		return "WARN (" + r.SigsumWarning + ")"
	default:
		return "ok"
	}
}

func runDiffCommand(args []string, deps CLIDeps) int {
	fs := newFlagSet("diff", "Show changes and CI provenance evidence between releases.", deps.Stderr)
	repoDir := fs.String("repo", "", "path to the TUF repository directory")
	manifestPath := fs.String("manifest", "", "candidate manifest JSON to diff against the latest release on its channel")
	fromPath := fs.String("from", "", "explicit previous manifest JSON")
	toPath := fs.String("to", "", "explicit next manifest JSON")
	chartValuesDir := fs.String("chart-values", "", "optional dataplane repo root to cross-check third-party chart digests")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if *repoDir == "" && *manifestPath == "" && *toPath == "" {
		return failUsage(deps.Stderr, "one of --repo, --manifest, or --to is required")
	}
	report, err := DiffReleases(DiffOptions{
		RepoDir:        *repoDir,
		ManifestPath:   *manifestPath,
		FromPath:       *fromPath,
		ToPath:         *toPath,
		ChartValuesDir: *chartValuesDir,
	})
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = io.WriteString(deps.Stdout, report.Format())
	return exitOK
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func newFlagSet(name, about string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "usage: allodium-release %s [flags]\n\n%s\n\nflags:\n", name, about)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK, true
	case err != nil:
		return exitUsage, true
	case fs.NArg() > 0:
		_, _ = fmt.Fprintf(fs.Output(), "unexpected arguments: %q\n", fs.Args())
		fs.Usage()
		return exitUsage, true
	}
	return exitOK, false
}

func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help" || arg == "help"
}

func failUsage(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprintf(stderr, "error: %s\n", msg)
	return exitUsage
}

func failCommand(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	return exitFailed
}

func loadPublicKeys(opener SignerOpener, specs []string) ([]*metadata.Key, error) {
	out := make([]*metadata.Key, 0, len(specs))
	for _, spec := range specs {
		k, err := opener.LoadPublicKey(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func openSigners(opener SignerOpener, specs []string) ([]Signer, func(), error) {
	signers := make([]Signer, 0, len(specs))
	closeAll := func() {
		for _, s := range signers {
			_ = s.Close()
		}
	}
	for _, spec := range specs {
		s, err := opener.OpenSigner(spec)
		if err != nil {
			closeAll()
			return nil, func() {}, err
		}
		signers = append(signers, s)
	}
	return signers, closeAll, nil
}

func loadRotateSigsumConfig(modeRaw, policyFile, submitKeyFile string) (*SigsumRootConfig, releasetrust.LogProofMode, error) {
	hasFiles := policyFile != "" || submitKeyFile != ""
	modeSet := strings.TrimSpace(modeRaw) != ""
	if !hasFiles && !modeSet {
		return nil, "", nil
	}
	var mode releasetrust.LogProofMode
	if modeSet {
		var err error
		mode, err = ParseSigsumMode(modeRaw)
		if err != nil {
			return nil, "", err
		}
	}
	if !hasFiles {
		return nil, mode, nil
	}
	cfg, err := loadSigsumFilesConfig(mode, policyFile, submitKeyFile)
	return cfg, "", err
}

func loadInitSigsumConfig(modeRaw, policyFile, submitKeyFile string) (*SigsumRootConfig, error) {
	mode, err := ParseSigsumMode(modeRaw)
	if err != nil {
		return nil, err
	}
	if policyFile == "" && submitKeyFile == "" {
		if mode == releasetrust.LogProofWarn {
			return &SigsumRootConfig{Mode: mode}, nil
		}
		return nil, nil
	}
	return loadSigsumFilesConfig(mode, policyFile, submitKeyFile)
}

func loadSigsumFilesConfig(mode releasetrust.LogProofMode, policyFile, submitKeyFile string) (*SigsumRootConfig, error) {
	if policyFile == "" || submitKeyFile == "" {
		return nil, errors.New("--sigsum-policy and --sigsum-submit-key must be provided together")
	}
	rawPolicy, err := os.ReadFile(policyFile)
	if err != nil {
		return nil, fmt.Errorf("read sigsum policy %s: %w", policyFile, err)
	}
	keyLines, err := LoadSigsumSubmitKeyLines(submitKeyFile)
	if err != nil {
		return nil, err
	}
	return &SigsumRootConfig{
		Mode:       mode,
		Policy:     string(rawPolicy),
		SubmitKeys: keyLines,
	}, nil
}

func parseRoleKeySpecs(opener SignerOpener, specs []string) (map[string][]*metadata.Key, error) {
	out := make(map[string][]*metadata.Key)
	for _, spec := range specs {
		role, keySpec, ok := strings.Cut(spec, ":")
		if !ok || role == "" || keySpec == "" {
			return nil, fmt.Errorf("invalid --add-key %q: want <role>:<key-spec>", spec)
		}
		k, err := opener.LoadPublicKey(keySpec)
		if err != nil {
			return nil, err
		}
		out[role] = append(out[role], k)
	}
	return out, nil
}

func parseRoleValueSpecs(specs []string) (map[string][]string, error) {
	out := make(map[string][]string)
	for _, spec := range specs {
		role, val, ok := strings.Cut(spec, ":")
		if !ok || role == "" || val == "" {
			return nil, fmt.Errorf("invalid --remove-key %q: want <role>:<key-id>", spec)
		}
		out[role] = append(out[role], val)
	}
	return out, nil
}

func parseRoleThresholdSpecs(specs []string) (map[string]int, error) {
	out := make(map[string]int)
	for _, spec := range specs {
		role, val, ok := strings.Cut(spec, ":")
		if !ok || role == "" || val == "" {
			return nil, fmt.Errorf("invalid --threshold %q: want <role>:<n>", spec)
		}
		n, err := strconv.Atoi(val)
		if err != nil {
			return nil, fmt.Errorf("invalid threshold %q: %w", spec, err)
		}
		out[role] = n
	}
	return out, nil
}
