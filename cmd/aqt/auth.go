// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/client"
	"github.com/aquitano/aqt-sync/internal/crypto"
	"github.com/aquitano/aqt-sync/internal/identity"
)

func (app *application) signupCmd() *cobra.Command {
	var (
		email      string
		ttl        time.Duration
		invite     string
		kc         kdfChoice
		noRecovery bool
	)
	cmd := &cobra.Command{
		Use:   "signup",
		Short: "Create a new account and attach this device",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.runSignup(email, firstNonEmpty(invite, os.Getenv("AQT_INVITE_TOKEN")), ttl, kc, !noRecovery)
		},
	}
	cmd.Flags().StringVar(&email, "email", "", "new account email")
	cmd.Flags().DurationVar(&ttl, "ttl", defaultSessionTTL, "how long to cache the unlocked key (0 = until lock or logout)")
	cmd.Flags().StringVar(&invite, "invite", "", "invite token, if the server requires one to register (or set AQT_INVITE_TOKEN)")
	cmd.Flags().BoolVar(&noRecovery, "no-recovery-key", false, "do not make a recovery key (a forgotten passphrase then loses everything)")
	addKdfFlags(cmd, &kc)
	return cmd
}

func (app *application) loginCmd() *cobra.Command {
	var (
		email    string
		ttl      time.Duration
		recovery bool
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Attach or unlock an existing account on this device",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			if recovery {
				err = app.runRecover(email, ttl, kdfChoice{preset: string(crypto.DefaultPreset)})
			} else {
				err = app.runLogin(email, ttl)
			}
			if err != nil {
				return err
			}
			app.noticeNewShares()
			return nil
		},
	}
	cmd.Flags().StringVar(&email, "email", "", "existing account email")
	cmd.Flags().DurationVar(&ttl, "ttl", defaultSessionTTL, "how long to cache the unlocked key (0 = until lock or logout)")
	cmd.Flags().BoolVar(&recovery, "recovery-key", false, "forgot the passphrase: unlock with the recovery key and set a new passphrase")
	return cmd
}

// kdfChoice holds the Argon2id tuning a command exposes. With no manual override
// it calibrates iterations to the preset's target unlock time on this machine;
// any explicit cost flag switches to exact, reproducible params instead.
type kdfChoice struct {
	preset    string
	timeCost  uint32
	memoryMiB uint32
	threads   uint8
}

func addKdfFlags(cmd *cobra.Command, k *kdfChoice) {
	cmd.Flags().StringVar(&k.preset, "kdf-preset", string(crypto.DefaultPreset), "Argon2id calibration target: interactive|moderate|sensitive")
	cmd.Flags().Uint32Var(&k.timeCost, "kdf-time", 0, "Argon2id iterations (manual override; skips calibration)")
	cmd.Flags().Uint32Var(&k.memoryMiB, "kdf-memory", 0, "Argon2id memory in MiB (manual override; skips calibration)")
	cmd.Flags().Uint8Var(&k.threads, "kdf-threads", 0, "Argon2id lanes (0 = auto: cores capped at 4)")
}

func (k kdfChoice) resolve() (crypto.KdfParams, error) {
	if k.timeCost != 0 || k.memoryMiB != 0 {
		return crypto.ManualKdfParams(k.timeCost, k.memoryMiB*1024, k.threads)
	}
	preset := crypto.KdfPreset(k.preset)
	fmt.Fprintf(os.Stderr, "calibrating Argon2id (%s target)...\n", preset)
	return crypto.CalibrateKdf(preset, k.threads)
}

// errNoUnlock is returned when the bootstrap's wrapped root will not open with the
// entered passphrase. Because the bootstrap endpoint returns an indistinguishable
// decoy for an unknown email, this is genuinely ambiguous: either no account exists
// for the email or the passphrase is wrong. Naming `aqt signup` matters for the
// first case — `login` cannot create an account, and the decoy means the client
// cannot say which half of the message applies.
var errNoUnlock = errors.New("could not unlock: no account exists for this email, or the passphrase is wrong; " +
	"`aqt signup --email <email>` creates a new account, `aqt login --recovery-key` resets a forgotten passphrase")

func validateSessionTTL(ttl time.Duration) error {
	if ttl < 0 {
		return errors.New("--ttl must be zero or positive")
	}
	// The profile stores int64(ttl/time.Second), so a sub-second TTL truncates to
	// 0, which means "cache until lock or logout" -- the opposite of a short expiry.
	if ttl > 0 && ttl < time.Second {
		return errors.New("--ttl minimum is 1s (0 means no expiry)")
	}
	return nil
}

// accountServer is the server signup or login talks to, already confirmed to answer
// as an aqt server.
type accountServer struct {
	url  string
	cl   *client.Client
	info api.ServerInfo
}

// connectAccountServer resolves the server for signup or login, asking on a terminal
// when nothing names one, and checks it before the caller prompts for anything else:
// a wrong URL, a plain-http remote, or an invite-only server is reported before the
// user has typed a passphrase.
func (app *application) connectAccountServer() (accountServer, error) {
	server, err := app.serverURL()
	if err != nil {
		return accountServer{}, err
	}
	if server == "" {
		if !interactiveStdin() {
			return accountServer{}, errNoServer
		}
		entered, err := promptLine("server URL: ")
		if err != nil {
			return accountServer{}, fmt.Errorf("read server URL: %w", err)
		}
		if server, err = normalizeServer(entered); err != nil {
			return accountServer{}, err
		}
	}
	if err := client.CheckSecure(server); err != nil {
		return accountServer{}, err
	}
	cl, err := app.newBoundClient(server, "")
	if err != nil {
		return accountServer{}, err
	}
	info, err := cl.ServerInfo()
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case err == nil && info.Service == api.ServerInfoService:
		if info.Capability > api.ClientCapability {
			fmt.Fprintf(os.Stderr, "warning: %s is newer than aqt %s; if anything fails, %s\n", server, version, upgradeAction(detectedInstall()))
		}
	case isNetworkError(err):
		return accountServer{}, fmt.Errorf("cannot reach %s: %w", server, err)
	case errors.Is(err, client.ErrNotFound) && cl.Live():
		// A server that predates /v1/info: nothing to learn up front.
	case err == nil, errors.Is(err, client.ErrNotFound), errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		return accountServer{}, fmt.Errorf("%s does not answer like an aqt server; check the URL", server)
	default:
		return accountServer{}, fmt.Errorf("contacting %s: %w", server, err)
	}
	return accountServer{url: server, cl: cl, info: info}, nil
}

func (app *application) runSignup(email, invite string, ttl time.Duration, kc kdfChoice, recovery bool) error {
	if err := validateSessionTTL(ttl); err != nil {
		return err
	}
	// Signing up over an existing profile would overwrite its saved token and
	// orphan that device's server-side session, leaving no way to revoke it.
	name := firstNonEmpty(app.profile, identity.DefaultProfile)
	if _, err := identity.Load(name); err == nil {
		return fmt.Errorf("a local profile %q already exists; run `aqt logout` first or pick a different --profile", name)
	}
	srv, err := app.connectAccountServer()
	if err != nil {
		return err
	}
	if email == "" {
		entered, err := promptLine("email: ")
		if err != nil {
			return fmt.Errorf("read email: %w", err)
		}
		email = entered
	}
	email = api.NormalizeEmail(email)
	if email == "" {
		return errors.New("email is required")
	}
	if invite == "" && srv.info.Registration == api.RegistrationInvite {
		if interactiveStdin() {
			if invite, err = promptLine("invite token: "); err != nil {
				return fmt.Errorf("read invite token: %w", err)
			}
		}
		if invite == "" {
			return fmt.Errorf("%s only accepts signups with an invite; pass --invite <token> or set AQT_INVITE_TOKEN", srv.url)
		}
	}
	pass, err := app.promptPassphrase("New passphrase: ")
	if err != nil {
		return err
	}
	if pass == "" {
		return errors.New("passphrase must not be empty")
	}
	// A typo'd first passphrase is unrecoverable (zero-knowledge), so on a terminal it
	// is confirmed. Without one there is nobody to confirm to and no second read to
	// make — a scripted signup (provisioning, containers, CI) pipes the passphrase
	// once — so the confirmation is skipped rather than failing with the misleading
	// "passphrases do not match".
	if interactiveStdin() {
		confirm, err := app.promptPassphrase("Confirm passphrase: ")
		if err != nil {
			return err
		}
		if confirm != pass {
			return errors.New("passphrases do not match")
		}
	}
	if err := app.createAccount(srv.cl, srv.url, email, pass, invite, ttl, kc, recovery); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nnext:\n"+
		"  aqt push <file>                    encrypt and upload a file\n"+
		"  aqt init <dir> && aqt sync <dir>   track a folder and keep it in sync\n"+
		"\non your other machines:\n"+
		"  aqt login --server %s --email %s\n", srv.url, email)
	return nil
}

func (app *application) runLogin(email string, ttl time.Duration) error {
	if err := validateSessionTTL(ttl); err != nil {
		return err
	}
	srv, err := app.connectAccountServer()
	if err != nil {
		return err
	}
	server, cl := srv.url, srv.cl
	if email == "" {
		entered, err := promptLine("email: ")
		if err != nil {
			return fmt.Errorf("read email: %w", err)
		}
		email = entered
	}
	email = api.NormalizeEmail(email)
	if email == "" {
		return errors.New("email is required")
	}
	// Logging a *different* account into an occupied profile would overwrite its token
	// and device id, orphaning that device's server-side session with nothing left to
	// revoke it by. `aqt signup` refuses exactly this; login must too — and before
	// prompting, so the user is not asked for a passphrase that was never going to be
	// used. Re-logging the same account into its own profile is the normal refresh
	// path and is handled below.
	name := firstNonEmpty(app.profile, identity.DefaultProfile)
	if prof, loadErr := identity.Load(name); loadErr == nil && prof.Token != "" &&
		!(sameServer(prof.Server, server) && strings.EqualFold(prof.Email, email)) { //nolint:staticcheck // QF1001: "not the same account on the same server" is the condition being tested; splitting it into two negations reads worse.
		return fmt.Errorf("profile %q is already logged in as %s on %s; run `aqt logout` first (which revokes that device), or use a different --profile",
			name, prof.Email, prof.Server)
	}
	boot, err := cl.Bootstrap(email)
	if err != nil {
		return err
	}
	pass, err := app.promptPassphrase("Passphrase: ")
	if err != nil {
		return err
	}
	if pass == "" {
		return errSessionRequired
	}
	uk, err := crypto.DeriveUnlockKey(pass, boot.Kdf)
	if err != nil {
		return err
	}
	defer uk.Wipe()
	rk, err := crypto.UnwrapRoot(boot.WrappedRoot, uk)
	if err != nil {
		return errNoUnlock
	}
	defer rk.Wipe()

	if prof, loadErr := identity.Load(firstNonEmpty(app.profile, identity.DefaultProfile)); loadErr == nil &&
		sameServer(prof.Server, server) && strings.EqualFold(prof.Email, email) && prof.Token != "" {
		authed, newErr := app.newBoundClient(server, prof.Token)
		if newErr != nil {
			return newErr
		}
		if err := validateAttachedDevice(authed, prof.DeviceID); err == nil {
			prof.Kdf, prof.WrappedRoot = boot.Kdf, boot.WrappedRoot
			prof.SessionTTLSeconds = int64(ttl / time.Second)
			if err := identity.Save(prof); err != nil {
				return err
			}
			if err := app.cacheSession(rk, ttl); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "logged in as %s · reused device %s · %s\n", email, prof.DeviceID, server)
			warnEncKeyUpgrade(upgradeEncKey(authed, email, prof.OwnerHandle, rk))
			return nil
		} else if !errors.Is(err, client.ErrUnauthorized) {
			return fmt.Errorf("validate existing device: %w", err)
		}
	}
	return app.attachDevice(cl, server, email, boot, rk, uk, ttl)
}

// errNoRecovery is errNoUnlock for the recovery key: the bootstrap's recovery wrap is
// a decoy both for an unknown email and for an account without a recovery key, so a
// failed unwrap cannot say which of those, or a wrong key, it was.
var errNoRecovery = errors.New("could not unlock: no account exists for this email, it has no recovery key, or this recovery key is wrong or was replaced")

// runRecover resets a forgotten passphrase: the recovery key unwraps the root key
// from the bootstrap's recovery wrap, the root key signs the attach challenge, and
// the new passphrase's wrap and verifier replace the old ones server-side. Every
// other device is signed out and logs in again with the new passphrase.
func (app *application) runRecover(email string, ttl time.Duration, kc kdfChoice) error {
	if err := validateSessionTTL(ttl); err != nil {
		return err
	}
	srv, err := app.connectAccountServer()
	if err != nil {
		return err
	}
	server, cl := srv.url, srv.cl
	email, err = readEmail(email)
	if err != nil {
		return err
	}
	if err := app.refuseOccupiedProfile(server, email); err != nil {
		return err
	}
	boot, err := cl.Bootstrap(email)
	if err != nil {
		return err
	}
	if boot.RecoveryWrappedRoot == nil {
		return errors.New("this server does not support recovery keys; upgrade it")
	}
	entered, err := app.promptPassphrase("Recovery key: ")
	if err != nil {
		return err
	}
	key, err := crypto.ParseRecoveryKey(entered)
	if err != nil {
		return err
	}
	defer key.Wipe()
	ruk := key.UnlockKey()
	defer ruk.Wipe()
	rk, err := crypto.UnwrapRoot(*boot.RecoveryWrappedRoot, ruk)
	if err != nil {
		return errNoRecovery
	}
	defer rk.Wipe()

	pass, err := app.promptPassphrase("New passphrase: ")
	if err != nil {
		return err
	}
	if pass == "" {
		return errors.New("passphrase must not be empty")
	}
	if interactiveStdin() {
		confirm, err := app.promptPassphrase("Confirm passphrase: ")
		if err != nil {
			return err
		}
		if confirm != pass {
			return errors.New("passphrases do not match")
		}
	}
	kdf, err := kc.resolve()
	if err != nil {
		return err
	}
	uk, err := crypto.DeriveUnlockKey(pass, kdf)
	if err != nil {
		return err
	}
	defer uk.Wipe()
	wrapped, err := crypto.WrapRoot(rk, uk)
	if err != nil {
		return err
	}
	ch, err := cl.Challenge(email)
	if err != nil {
		return err
	}
	if len(ch.Nonce) != api.ChallengeNonceSize {
		return fmt.Errorf("the server sent a %d-byte login challenge instead of %d bytes; refusing to sign it", len(ch.Nonce), api.ChallengeNonceSize)
	}
	signing := crypto.DeriveSigningKey(rk)
	resp, err := cl.Recover(api.RecoverRequest{
		Email:            email,
		ChallengeID:      ch.ChallengeID,
		Signature:        ed25519.Sign(signing, ch.Nonce),
		RecoveryVerifier: crypto.DeriveAuthVerifier(ruk),
		DeviceName:       deviceName(),
		Kdf:              kdf,
		WrappedRoot:      wrapped,
		AuthVerifier:     crypto.DeriveAuthVerifier(uk),
	})
	if errors.Is(err, client.ErrUnauthorized) {
		return errNoRecovery
	}
	if err != nil {
		return err
	}
	authed, err := app.newBoundClient(server, resp.Token)
	if err != nil {
		return err
	}
	if err := validateAttachedDevice(authed, resp.DeviceID); err != nil {
		return fmt.Errorf("recovery was not authenticated; no profile was saved: %w", err)
	}
	fingerprint := crypto.KeyFingerprint(signing.Public().(ed25519.PublicKey))
	if err := app.saveProfile(server, email, fingerprint, kdf, wrapped, resp, ttl); err != nil {
		return err
	}
	if err := app.cacheSession(rk, ttl); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "recovered %s · new passphrase set · device %s · %s\n", email, resp.DeviceID, server)
	fmt.Fprintln(os.Stderr, "every other device was signed out; log in there with the new passphrase. The recovery key still works.")
	warnEncKeyUpgrade(upgradeEncKey(authed, email, resp.OwnerHandle, rk))
	return nil
}

// readEmail prompts for the account email when none was given, and normalizes it.
func readEmail(email string) (string, error) {
	if email == "" {
		entered, err := promptLine("email: ")
		if err != nil {
			return "", fmt.Errorf("read email: %w", err)
		}
		email = entered
	}
	email = api.NormalizeEmail(email)
	if email == "" {
		return "", errors.New("email is required")
	}
	return email, nil
}

// refuseOccupiedProfile stops a login from attaching a *different* account into a
// profile that is logged in: overwriting its token and device id would orphan that
// device's server-side session with nothing left to revoke it by. `aqt signup`
// refuses exactly this, and login checks before prompting, so nobody types a secret
// that was never going to be used. The same account on the same server is the
// normal refresh path.
func (app *application) refuseOccupiedProfile(server, email string) error {
	name := firstNonEmpty(app.profile, identity.DefaultProfile)
	if prof, err := identity.Load(name); err == nil && prof.Token != "" &&
		!(sameServer(prof.Server, server) && strings.EqualFold(prof.Email, email)) { //nolint:staticcheck // QF1001: "not the same account on the same server" is the condition being tested; splitting it into two negations reads worse.
		return fmt.Errorf("profile %q is already logged in as %s on %s; run `aqt logout` first (which revokes that device), or use a different --profile",
			name, prof.Email, prof.Server)
	}
	return nil
}

func validateAttachedDevice(cl *client.Client, deviceID string) error {
	devices, err := cl.ListDevices()
	if err != nil {
		return err
	}
	for _, device := range devices {
		if device.ID == deviceID {
			return nil
		}
	}
	return errors.New("authenticated device was not returned by the server")
}

func (app *application) lockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Forget the cached unlocked key but keep this device attached",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := firstNonEmpty(app.profile, identity.DefaultProfile)
			if err := identity.ClearSession(name); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "locked; this device remains attached")
			return nil
		},
	}
}

func (app *application) logoutCmd() *cobra.Command {
	var (
		allDevices bool
		yes        bool
	)
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Revoke this device and remove its local profile and cached key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if allDevices {
				if err := confirmDestructive("Revoke every device on the account and remove this local profile? [y/N] ", yes); err != nil {
					return err
				}
			}
			cl, prof, err := app.authedClient()
			if err != nil {
				return err
			}
			if allDevices {
				devices, err := cl.ListDevices()
				if err != nil {
					return err
				}
				for _, device := range devices {
					if device.ID == prof.DeviceID {
						continue
					}
					if err := cl.DeleteDevice(device.ID); err != nil {
						return fmt.Errorf("revoke device %s: %w", device.ID, err)
					}
				}
			}
			if err := cl.DeleteDevice(prof.DeviceID); err != nil {
				// A passphrase change on another device revokes this token, so the
				// server already dropped the device. Treat that as done and still
				// remove the local profile rather than stranding it.
				if errors.Is(err, client.ErrUnauthorized) || errors.Is(err, client.ErrNotFound) {
					fmt.Fprintln(os.Stderr, "device already revoked on the server; removing local profile")
				} else {
					return fmt.Errorf("revoke current device: %w", err)
				}
			}
			if err := identity.Delete(prof.Name); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "logged out; device revoked and local credentials removed")
			return nil
		},
	}
	cmd.Flags().BoolVar(&allDevices, "all-devices", false, "revoke every device on the account before removing this profile")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the --all-devices confirmation prompt")
	return cmd
}

// createAccount mints a random root key, wraps it under the passphrase-derived
// unlock key, and registers the account with the wrapped root, the verifier, and the
// signing public key. The root key never leaves this machine; the passphrase change
// later re-wraps it without touching any data.
func (app *application) createAccount(cl *client.Client, server, email, pass, invite string, ttl time.Duration, kc kdfChoice, recovery bool) error {
	if recovery {
		fmt.Fprintln(os.Stderr, "Your passphrase wraps your encryption key. We never see it; only the recovery key shown next can reset it.")
	} else {
		fmt.Fprintln(os.Stderr, "Your passphrase wraps your encryption key. We never see it and it CANNOT be reset.")
	}

	kdf, err := kc.resolve()
	if err != nil {
		return err
	}
	rk, err := crypto.GenerateMasterKey()
	if err != nil {
		return err
	}
	defer rk.Wipe()
	uk, err := crypto.DeriveUnlockKey(pass, kdf)
	if err != nil {
		return err
	}
	defer uk.Wipe()
	wrappedRoot, err := crypto.WrapRoot(rk, uk)
	if err != nil {
		return err
	}
	signing := crypto.DeriveSigningKey(rk)
	encPub := crypto.DeriveEncKey(rk).Public()
	resp, err := cl.CreateAccount(api.CreateAccountRequest{
		Email:        email,
		Kdf:          kdf,
		PublicKey:    signing.Public().(ed25519.PublicKey),
		WrappedRoot:  wrappedRoot,
		AuthVerifier: crypto.DeriveAuthVerifier(uk),
		DeviceName:   deviceName(),
		InviteToken:  invite,
		EncPublicKey: encPub,
		EncKeySig:    crypto.SignEncKey(signing, encPub),
	})
	if errors.Is(err, client.ErrConflict) {
		return errors.New("an account already exists for this email; use `aqt login` to attach this device")
	}
	if err != nil {
		return err
	}
	authed, err := app.newBoundClient(server, resp.Token)
	if err != nil {
		return err
	}
	// A signup for an email that is already taken gets a success-shaped response with
	// a token that authenticates nothing (the server's enumeration defence), so the
	// validation below is what detects it. Report the likely cause rather than the
	// mechanism — and do not claim the account exists, which is what the server
	// deliberately declined to say.
	if err := validateAttachedDevice(authed, resp.DeviceID); err != nil {
		return fmt.Errorf("account creation was not authenticated; no profile was saved. "+
			"If you already have an account for %s, run `aqt login --email %s` instead: %w", email, email, err)
	}
	fingerprint := crypto.KeyFingerprint(signing.Public().(ed25519.PublicKey))
	if err := app.saveProfile(server, email, fingerprint, kdf, wrappedRoot, resp, ttl); err != nil {
		return err
	}
	if err := app.cacheSession(rk, ttl); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "signed up as %s · device %s · %s\n", email, resp.DeviceID, server)
	if recovery {
		if err := issueRecoveryKey(authed, rk, uk); err != nil {
			fmt.Fprintf(os.Stderr, "warning: no usable recovery key was made (%v); `aqt passphrase recovery-key` makes one\n", err)
		}
	}
	return nil
}

// issueRecoveryKey mints a recovery key, stores its wrap of rk (proving the current
// passphrase with uk), and shows it once. The key itself never leaves this machine.
func issueRecoveryKey(cl *client.Client, rk crypto.MasterKey, uk crypto.UnlockKey) error {
	key, err := crypto.GenerateRecoveryKey()
	if err != nil {
		return err
	}
	defer key.Wipe()
	ruk := key.UnlockKey()
	defer ruk.Wipe()
	wrapped, err := crypto.WrapRoot(rk, ruk)
	if err != nil {
		return err
	}
	err = cl.SetRecoveryKey(api.RecoveryKeyRequest{
		WrappedRoot:      wrapped,
		RecoveryVerifier: crypto.DeriveAuthVerifier(ruk),
		AuthVerifier:     crypto.DeriveAuthVerifier(uk),
		IdentityKey:      crypto.IdentityKey(rk),
	})
	if errors.Is(err, client.ErrNotFound) {
		return errors.New("this server does not support recovery keys; upgrade it")
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "\nYour recovery key is the only way back in if you forget your passphrase. Store it offline, away from this machine; it is shown once:")
	if _, err := fmt.Println(key.Encode()); err != nil {
		return fmt.Errorf("the server now holds a new recovery key that could not be shown, so any older key no longer works: %w", err)
	}
	fmt.Fprintln(os.Stderr, "`aqt login --recovery-key` uses it; `aqt passphrase recovery-key` replaces it.")
	return nil
}

// attachDevice logs this device in to an existing account. The root key (rk) and
// unlock key (uk) were already recovered from the bootstrap during login; here it
// signs the challenge with the signing key and presents the passphrase verifier, so
// both the master key and the current passphrase are proven.
func (app *application) attachDevice(cl *client.Client, server, email string, boot api.SaltResponse, rk crypto.MasterKey, uk crypto.UnlockKey, ttl time.Duration) error {
	signing := crypto.DeriveSigningKey(rk)
	ch, err := cl.Challenge(email)
	if err != nil {
		return err
	}
	if len(ch.Nonce) != api.ChallengeNonceSize {
		return fmt.Errorf("the server sent a %d-byte login challenge instead of %d bytes; refusing to sign it", len(ch.Nonce), api.ChallengeNonceSize)
	}
	resp, err := cl.AttachDevice(api.AttachDeviceRequest{
		Email:        email,
		ChallengeID:  ch.ChallengeID,
		Signature:    ed25519.Sign(signing, ch.Nonce),
		AuthVerifier: crypto.DeriveAuthVerifier(uk),
		DeviceName:   deviceName(),
	})
	if err != nil {
		return err
	}
	authed, err := app.newBoundClient(server, resp.Token)
	if err != nil {
		return err
	}
	if err := validateAttachedDevice(authed, resp.DeviceID); err != nil {
		return fmt.Errorf("login was not authenticated; no profile was saved: %w", err)
	}
	fingerprint := crypto.KeyFingerprint(signing.Public().(ed25519.PublicKey))
	if err := app.saveProfile(server, email, fingerprint, boot.Kdf, boot.WrappedRoot, resp, ttl); err != nil {
		return err
	}
	if err := app.cacheSession(rk, ttl); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "logged in as %s · attached device %s · %s\n", email, resp.DeviceID, server)
	warnEncKeyUpgrade(upgradeEncKey(authed, email, resp.OwnerHandle, rk))
	return nil
}

// warnEncKeyUpgrade reports a failed enc-key upgrade without failing the login it
// rides on: the login itself succeeded, and the next one retries the upgrade.
func warnEncKeyUpgrade(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: shares could not be moved to post-quantum keys yet; run `aqt login` again to retry: %v\n", err)
	}
}

// cacheSession stores the freshly recovered root key for the active profile.
func (app *application) cacheSession(rk crypto.MasterKey, ttl time.Duration) error {
	return identity.SaveSession(firstNonEmpty(app.profile, identity.DefaultProfile), rk, ttl)
}

func (app *application) saveProfile(server, email, fingerprint string, kdf crypto.KdfParams, wrappedRoot crypto.SealedBlob, resp api.AuthResponse, ttl time.Duration) error {
	p := &identity.Profile{
		Name:              firstNonEmpty(app.profile, identity.DefaultProfile),
		Server:            server,
		Email:             email,
		OwnerHandle:       resp.OwnerHandle,
		DeviceID:          resp.DeviceID,
		Token:             resp.Token,
		Fingerprint:       fingerprint,
		Kdf:               kdf,
		WrappedRoot:       wrappedRoot,
		AuthEpoch:         resp.Epoch,
		SessionTTLSeconds: int64(ttl / time.Second),
	}
	if err := identity.Save(p); err != nil {
		return err
	}
	return nil
}

func (app *application) whoamiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the current account and device",
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := app.loadProfile()
			if err != nil {
				return err
			}
			if app.json {
				return printJSON(map[string]string{
					"email": p.Email, "deviceId": p.DeviceID,
					"fingerprint": p.Fingerprint, "server": p.Server,
				})
			}
			fingerprint := p.Fingerprint
			if fingerprint == "" {
				fingerprint = "key unknown (re-login to populate)"
			}
			fmt.Printf("%s · device %s · %s · %s\n", p.Email, p.DeviceID, fingerprint, p.Server)
			return nil
		},
	}
	markJSONSupported(cmd)
	return cmd
}

func (app *application) passphraseCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "passphrase",
		Short: "Manage your account passphrase",
	}

	var changeKc kdfChoice
	change := &cobra.Command{
		Use:   "change",
		Short: "Re-wrap your encryption key under a new passphrase (other devices must re-login)",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return app.runPassphraseChange(changeKc) },
	}
	addKdfFlags(change, &changeKc)
	cmd.AddCommand(change)

	var calibrateKc kdfChoice
	calibrate := &cobra.Command{
		Use:   "calibrate",
		Short: "Re-tune Argon2id cost for this account, keeping the passphrase (other devices must re-login)",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return app.runPassphraseCalibrate(calibrateKc) },
	}
	addKdfFlags(calibrate, &calibrateKc)
	cmd.AddCommand(calibrate)

	var rotateYes bool
	rotateRoot := &cobra.Command{
		Use:   "rotate-root",
		Short: "Replace the account root key after compromise (revokes every other device)",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return app.runRootKeyRotation(rotateYes) },
	}
	rotateRoot.Flags().BoolVarP(&rotateYes, "yes", "y", false, "skip the confirmation prompt")
	cmd.AddCommand(rotateRoot)

	cmd.AddCommand(&cobra.Command{
		Use:   "recovery-key",
		Short: "Make a new recovery key, replacing any earlier one",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return app.runRecoveryKey() },
	})

	return cmd
}

func (app *application) runRecoveryKey() error {
	cl, prof, err := app.authedClient()
	if err != nil {
		return err
	}
	pass, err := app.promptPassphrase("Passphrase: ")
	if err != nil {
		return err
	}
	uk, err := crypto.DeriveUnlockKey(pass, prof.Kdf)
	if err != nil {
		return err
	}
	defer uk.Wipe()
	rk, err := crypto.UnwrapRoot(prof.WrappedRoot, uk)
	if err != nil {
		return errors.New("passphrase is incorrect")
	}
	defer rk.Wipe()
	return issueRecoveryKey(cl, rk, uk)
}

// rewrapRoot re-wraps the account root key under newPass with newKdf and uploads
// the new wrap. The root key is unchanged, so nothing is re-encrypted; the server
// bumps the auth epoch, so every other device's token stops working until it
// re-logs in. oldUK proves the current passphrase. This device keeps its session
// (the root key, and so the cached master key, is untouched).
func rewrapRoot(cl *client.Client, prof *identity.Profile, rk crypto.MasterKey, oldUK crypto.UnlockKey, newPass string, newKdf crypto.KdfParams) error {
	newUK, err := crypto.DeriveUnlockKey(newPass, newKdf)
	if err != nil {
		return err
	}
	defer newUK.Wipe()
	newWrapped, err := crypto.WrapRoot(rk, newUK)
	if err != nil {
		return err
	}
	resp, err := cl.ChangePassphrase(api.PassphraseChangeRequest{
		Kdf:             newKdf,
		WrappedRoot:     newWrapped,
		OldAuthVerifier: crypto.DeriveAuthVerifier(oldUK),
		NewAuthVerifier: crypto.DeriveAuthVerifier(newUK),
		ExpectedEpoch:   prof.AuthEpoch,
	})
	if err != nil {
		return err
	}
	prof.Kdf = newKdf
	prof.WrappedRoot = newWrapped
	prof.AuthEpoch = resp.Epoch
	return identity.Save(prof)
}

// runPassphraseChange re-wraps the account's root key under a new passphrase, with
// KDF params calibrated (or overridden) for this machine so the change never
// silently downgrades the cost.
func (app *application) runPassphraseChange(kc kdfChoice) error {
	cl, prof, err := app.authedClient()
	if err != nil {
		return err
	}

	oldPass, err := app.promptPassphrase("Current passphrase: ")
	if err != nil {
		return err
	}
	oldUK, err := crypto.DeriveUnlockKey(oldPass, prof.Kdf)
	if err != nil {
		return err
	}
	defer oldUK.Wipe()
	// Unwrapping the local wrapped root both proves the current passphrase and
	// recovers the root key to re-wrap.
	rk, err := crypto.UnwrapRoot(prof.WrappedRoot, oldUK)
	if err != nil {
		return errors.New("current passphrase is incorrect")
	}
	defer rk.Wipe()

	newPass, err := app.promptPassphrase("New passphrase: ")
	if err != nil {
		return err
	}
	if newPass == "" {
		return errors.New("new passphrase must not be empty")
	}
	if newPass == oldPass {
		return errors.New("new passphrase is the same as the current one")
	}
	confirm, err := app.promptPassphrase("Confirm new passphrase: ")
	if err != nil {
		return err
	}
	if newPass != confirm {
		return errors.New("passphrases do not match")
	}

	newKdf, err := kc.resolve()
	if err != nil {
		return err
	}
	if err := rewrapRoot(cl, prof, rk, oldUK, newPass, newKdf); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "passphrase changed; other devices must re-login with the new passphrase")
	return nil
}

// runPassphraseCalibrate re-tunes the account's Argon2id params without changing
// the passphrase: it re-wraps the same root key under the same passphrase with
// freshly calibrated params. Because the wrap and verifier change, the server
// bumps the auth epoch, so other devices must re-login (they fetch the new params).
func (app *application) runPassphraseCalibrate(kc kdfChoice) error {
	cl, prof, err := app.authedClient()
	if err != nil {
		return err
	}
	pass, err := app.promptPassphrase("Passphrase: ")
	if err != nil {
		return err
	}
	oldUK, err := crypto.DeriveUnlockKey(pass, prof.Kdf)
	if err != nil {
		return err
	}
	defer oldUK.Wipe()
	rk, err := crypto.UnwrapRoot(prof.WrappedRoot, oldUK)
	if err != nil {
		return errors.New("passphrase is incorrect")
	}
	defer rk.Wipe()

	newKdf, err := kc.resolve()
	if err != nil {
		return err
	}
	if err := rewrapRoot(cl, prof, rk, oldUK, pass, newKdf); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "argon2id re-tuned (time=%d memory=%dMiB threads=%d); other devices must re-login\n",
		newKdf.Time, newKdf.Memory/1024, newKdf.Threads)
	return nil
}

// runRootKeyRotation recovers every content key with the current root, wraps each
// under a newly generated root, and asks the server to switch the full account
// identity in one transaction. Existing convergent objects remain readable because
// their per-object keys live in the sealed roots; future writes derive convergence
// from the new root.
func (app *application) runRootKeyRotation(assumeYes bool) error {
	cl, prof, err := app.authedClient()
	if err != nil {
		return err
	}
	pass, err := app.promptPassphrase("Current passphrase: ")
	if err != nil {
		return err
	}
	uk, err := crypto.DeriveUnlockKey(pass, prof.Kdf)
	if err != nil {
		return err
	}
	defer uk.Wipe()
	oldRoot, err := crypto.UnwrapRoot(prof.WrappedRoot, uk)
	if err != nil {
		return errors.New("current passphrase is incorrect")
	}
	defer oldRoot.Wipe()
	// A piped invocation must not silently revoke every other device: without a
	// terminal to confirm on, the rotation requires an explicit -y.
	if !assumeYes {
		if !interactiveStdin() {
			return errors.New("root-key rotation revokes every other device; confirmation required (pass -y to proceed non-interactively)")
		}
		ok, err := promptYesNo("Rotate the account root key and revoke every other device? [y/N] ", false)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("root-key rotation cancelled")
		}
	}
	newRoot, err := crypto.GenerateMasterKey()
	if err != nil {
		return err
	}
	defer newRoot.Wipe()
	newWrapped, err := crypto.WrapRoot(newRoot, uk)
	if err != nil {
		return err
	}
	resources, err := cl.ListResources()
	if err != nil {
		return err
	}
	signing := crypto.DeriveSigningKey(newRoot)
	oldSigning := crypto.DeriveSigningKey(oldRoot).Public().(ed25519.PublicKey)
	resourceMigrations := make([]api.KeyWrapMigration, 0, len(resources))
	var outgoing []api.GrantSignatureMigration
	for _, r := range resources {
		if r.WrappedKey == nil {
			continue
		}
		ck, err := crypto.UnwrapKey(*r.WrappedKey, [crypto.KeySize]byte(oldRoot))
		if err != nil {
			return fmt.Errorf("unwrap resource %s: %w", r.ID, err)
		}
		resigned, err := resignGrants(cl, r, ck, oldSigning, signing, prof.OwnerHandle)
		if err != nil {
			ck.Wipe()
			return err
		}
		outgoing = append(outgoing, resigned...)
		wrapped, err := crypto.WrapKey(ck, [crypto.KeySize]byte(newRoot))
		ck.Wipe()
		if err != nil {
			return fmt.Errorf("rewrap resource %s: %w", r.ID, err)
		}
		resourceMigrations = append(resourceMigrations, api.KeyWrapMigration{ID: r.ID, WrappedKey: wrapped, ExpectedVersion: r.Version})
	}
	snaps, err := cl.ListSnapshots("")
	if err != nil {
		return err
	}
	snapshotMigrations := make([]api.KeyWrapMigration, 0, len(snaps))
	for _, snap := range snaps {
		if snap.WrappedKey == nil {
			continue
		}
		ck, err := crypto.UnwrapKey(*snap.WrappedKey, [crypto.KeySize]byte(oldRoot))
		if err != nil {
			return fmt.Errorf("unwrap snapshot %s: %w", snap.ID, err)
		}
		wrapped, err := crypto.WrapKey(ck, [crypto.KeySize]byte(newRoot))
		ck.Wipe()
		if err != nil {
			return fmt.Errorf("rewrap snapshot %s: %w", snap.ID, err)
		}
		snapshotMigrations = append(snapshotMigrations, api.KeyWrapMigration{ID: snap.ID, WrappedKey: wrapped})
	}
	newEnc := crypto.DeriveEncKey(newRoot).Public()
	grantMigrations, err := rewrapIncomingGrants(cl, oldRoot, newEnc, prof.OwnerHandle)
	if err != nil {
		return err
	}
	resp, err := cl.RotateRootKey(api.RootKeyRotationRequest{
		Kdf: prof.Kdf, WrappedRoot: newWrapped, OldAuthVerifier: crypto.DeriveAuthVerifier(uk), NewAuthVerifier: crypto.DeriveAuthVerifier(uk), ExpectedEpoch: prof.AuthEpoch,
		PublicKey: signing.Public().(ed25519.PublicKey), EncPublicKey: newEnc, EncKeySig: crypto.SignEncKey(signing, newEnc),
		Resources: resourceMigrations, Snapshots: snapshotMigrations, IncomingGrants: grantMigrations, OutgoingGrants: outgoing,
	})
	if errors.Is(err, client.ErrConflict) {
		return errors.New("account data changed while preparing root-key rotation; re-run it")
	}
	if err != nil {
		return err
	}
	prof.Token, prof.WrappedRoot, prof.AuthEpoch = resp.Token, newWrapped, resp.Epoch
	prof.Fingerprint = crypto.KeyFingerprint(signing.Public().(ed25519.PublicKey))
	if err := identity.Save(prof); err != nil {
		return err
	}
	if err := app.cacheSession(newRoot, sessionTTL(prof)); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "account root key rotated; all other devices were revoked and must re-login")
	if slices.ContainsFunc(outgoing, func(m api.GrantSignatureMigration) bool { return m.Signature != nil }) {
		fmt.Fprintln(os.Stderr, "your shares are now signed by your new identity key: anyone who pinned your old one will see them as unsigned until they compare fingerprints and pin the new one")
	}
	fmt.Fprintln(os.Stderr, "any recovery key wrapped the old root key and no longer works; `aqt passphrase recovery-key` makes a new one")
	return nil
}

// resignGrants re-signs a resource's grants under a new identity key for a root-key
// rotation. Only the ones the old identity signed over ck are re-signed; the rest were
// never this account's to vouch for, and are listed with no new signature so the
// server keeps theirs. Listing every grant lets the server refuse a rotation that
// missed one created since, which would keep a signature recipients no longer accept.
func resignGrants(cl *client.Client, r api.ResourceListItem, ck crypto.ContentKey, oldIdentity ed25519.PublicKey, signing ed25519.PrivateKey, handle string) ([]api.GrantSignatureMigration, error) {
	if r.GrantCount == 0 || r.Reclaimed {
		return nil, nil
	}
	grants, err := cl.ListGrants(r.ID)
	if err != nil {
		return nil, fmt.Errorf("list grants of %s: %w", r.ID, err)
	}
	out := make([]api.GrantSignatureMigration, 0, len(grants))
	for _, g := range grants {
		m := api.GrantSignatureMigration{ResourceID: r.ID, GranteeHandle: g.GranteeHandle, ExpectedSignature: g.Signature}
		if crypto.VerifyGrant(oldIdentity, g.Signature, ck, r.ID, handle, g.GranteeHandle) {
			m.Signature = crypto.SignGrant(signing, ck, r.ID, handle, g.GranteeHandle)
		}
		out = append(out, m)
	}
	return out, nil
}

// rewrapIncomingGrants unwraps every grant made to this account with the key derived
// from oldRoot and re-wraps it to newEnc, for a request that switches the published
// enc key and the wraps together.
func rewrapIncomingGrants(cl *client.Client, oldRoot crypto.MasterKey, newEnc []byte, handle string) ([]api.GrantKeyMigration, error) {
	shares, err := cl.ListShares()
	if err != nil {
		return nil, err
	}
	migrations := make([]api.GrantKeyMigration, 0, len(shares))
	for _, share := range shares {
		ck, err := crypto.UnwrapGrant(share.WrappedKey, oldRoot, share.ResourceID, share.OwnerHandle, handle)
		if err != nil {
			return nil, fmt.Errorf("unwrap incoming grant %s (remove it with `aqt shares rm %s` if it never opened): %w", share.ResourceID, share.ResourceID, err)
		}
		wrapped, err := crypto.WrapGrant(ck, newEnc, share.ResourceID, share.OwnerHandle, handle)
		ck.Wipe()
		if err != nil {
			return nil, fmt.Errorf("rewrap incoming grant %s: %w", share.ResourceID, err)
		}
		migrations = append(migrations, api.GrantKeyMigration{
			ResourceID: share.ResourceID, OwnerHandle: share.OwnerHandle,
			WrappedKey: wrapped, ExpectedWrappedKey: share.WrappedKey,
		})
	}
	return migrations, nil
}

// upgradeEncKey moves an account that still publishes a pre-X-Wing enc key onto the
// X-Wing key derived from rk, re-wrapping its incoming grants in the same request so
// no X25519 wrap survives the switch. Login runs it because that is when a device
// holds both the root key and a client; an account already on X-Wing costs one
// lookup. The lookup answers a pre-X-Wing account with a decoy, which is simply
// "not this account's key" here.
func upgradeEncKey(cl *client.Client, email, handle string, rk crypto.MasterKey) error {
	enc := crypto.DeriveEncKey(rk).Public()
	published, err := cl.AccountKeys(email)
	if err != nil {
		return err
	}
	if bytes.Equal(published.EncPublicKey, enc) {
		return nil
	}
	grants, err := rewrapIncomingGrants(cl, rk, enc, handle)
	if err != nil {
		return err
	}
	if err := cl.UpgradeEncKey(api.EncKeyUpgradeRequest{
		EncPublicKey:   enc,
		EncKeySig:      crypto.SignEncKey(crypto.DeriveSigningKey(rk), enc),
		IncomingGrants: grants,
	}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "moved account-to-account shares to post-quantum keys (%d incoming re-wrapped)\n", len(grants))
	return nil
}

func deviceName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "unnamed-device"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
