package catalogselection

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const EstateSchema = "melusina.store-catalog-pointer.v2"
const EstateSeedSize = mldsa65.SeedSize

const (
	catalogSelectionPurpose = "store.catalog-selection"
	estateProofContext      = "melusina.estate.proof.v1"
	maxSafeInteger          = (1 << 53) - 1
)

var (
	installIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,191}$`)
	nativeAppID      = regexp.MustCompile(`^[0-9acdefghjkmnpqrstuvwxyz]{52}$`)
	releaseVersion   = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,128}$`)
)

// EstateSigner has one purpose and one installed tenant. Its public identity
// must match the Store decision key enrolled in the installer's profile.
type EstateSigner struct {
	tenant      string
	fingerprint string
	key         *mldsa65.PrivateKey
}

func NewEstateSigner(installID, decisionKeyID string, seed *[EstateSeedSize]byte) (*EstateSigner, error) {
	if !installIDPattern.MatchString(installID) || seed == nil {
		return nil, errors.New("invalid estate catalog signing configuration")
	}
	public, private := mldsa65.NewKeyFromSeed(seed)
	id, fingerprint := estateDecisionIdentity(public.Bytes())
	if decisionKeyID != id {
		return nil, errors.New("catalog signing credential differs from the enrolled Store decision key")
	}
	return &EstateSigner{tenant: installID, fingerprint: fingerprint, key: private}, nil
}

// EstateDecisionIdentity returns the public key ID and fingerprint for a Store seed.
func EstateDecisionIdentity(seed *[EstateSeedSize]byte) (id, fingerprint string) {
	public, _ := mldsa65.NewKeyFromSeed(seed)
	return estateDecisionIdentity(public.Bytes())
}

func estateDecisionIdentity(public []byte) (id, fingerprint string) {
	digest := sha256.Sum256(public)
	return "ml-dsa-65:" + base64.RawURLEncoding.EncodeToString(public), hex.EncodeToString(digest[:])
}

// Sign seals a catalog selection already verified by the Store against its
// operator signature, immutable generation, and serving policy.
func (s *EstateSigner) Sign(selection Pointer) (Pointer, error) {
	if s == nil || s.key == nil || selection.Schema != Schema {
		return Pointer{}, errors.New("estate signing requires a Store operator selection")
	}
	signed := selection
	signed.Schema = EstateSchema
	body, err := canonicalEstateSelection(signed)
	if err != nil {
		return Pointer{}, err
	}
	encode := base64.RawURLEncoding.EncodeToString
	message := strings.Join([]string{
		"ml-dsa-65-v1",
		encode([]byte(s.tenant)),
		encode([]byte(catalogSelectionPurpose)),
		encode([]byte(signed.AppID)),
		s.fingerprint,
		encode(body),
	}, ".")
	signature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.key, []byte(message), []byte(estateProofContext), true, signature); err != nil {
		return Pointer{}, err
	}
	signed.OperatorSignature = message + "." + encode(signature)
	return signed, nil
}

func canonicalEstateSelection(p Pointer) ([]byte, error) {
	if p.Schema != EstateSchema || !nativeAppID.MatchString(p.AppID) || !canonicalHex(p.PackageID, 32) ||
		!releaseVersion.MatchString(p.Version) || p.PublishedAt <= 0 || p.PublishedAt > maxSafeInteger {
		return nil, errors.New("invalid estate catalog selection identity or version")
	}
	for _, digest := range []string{p.AppHash, p.ReleaseHash, p.StageID, p.CatalogSHA256, p.ServingDomainHash} {
		if !canonicalHex(digest, 64) {
			return nil, errors.New("invalid estate catalog selection digest")
		}
	}

	// All strings are restricted to ASCII. Marshal sorts map keys, so the
	// payload bytes match the ordered JSON read by the estate verifier.
	fields := map[string]any{
		"schema": p.Schema, "appId": p.AppID, "packageId": p.PackageID, "version": p.Version,
		"appHash": p.AppHash, "releaseHash": p.ReleaseHash, "stageId": p.StageID, "catalogSha256": p.CatalogSHA256,
		"servingDomainHash": p.ServingDomainHash, "publishedAt": p.PublishedAt,
	}
	if p.PreviousAppHash != "" || p.PreviousVersion != "" || p.PreviousValidUntil != 0 {
		if !canonicalHex(p.PreviousAppHash, 64) || !releaseVersion.MatchString(p.PreviousVersion) ||
			p.PreviousValidUntil <= 0 || p.PreviousValidUntil > maxSafeInteger {
			return nil, errors.New("incomplete estate catalog predecessor")
		}
		fields["previousAppHash"] = p.PreviousAppHash
		fields["previousVersion"] = p.PreviousVersion
		fields["previousValidUntil"] = p.PreviousValidUntil
	}
	return json.Marshal(fields)
}

func canonicalHex(value string, length int) bool {
	if len(value) != length || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
