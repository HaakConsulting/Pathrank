"""Per-edge abuse profiles: viability + detection risk + category.

BloodHound treats every edge as an equal "1 hop" and optimizes for the
*shortest* path. In reality edges differ on two axes an operator actually
weighs:

  - viability   how reliably the edge can be abused once you reach it
                (``GenericAll`` is near-guaranteed; ``CanRDP`` needs creds,
                reachability and usually dodging EDR).
  - detection   how loud the abuse is. ``DCSync`` and NTLM-relay ESCs scream;
                ``HasSession`` -> ``AdminTo`` is quiet. This is the axis
                BloodHound has no concept of, and the one a client with a SOC
                pays to see.

PathRank scores a path on the *weakest viability link* (a chain fails at its
flakiest step, not in proportion to its length) and charges an OPSEC cost for
the *noisiest* step. See scorer.py.
"""

from __future__ import annotations

from dataclasses import dataclass

# Edge categories, used for tier-boundary reasoning and reporting.
STRUCTURAL = "structural"   # free graph relations (no real "abuse")
DOMINANCE = "dominance"     # full object/credential takeover
LATERAL = "lateral"         # code-exec / movement between hosts
DELEGATION = "delegation"   # Kerberos delegation abuse
ADCS = "adcs"               # AD CS certificate escalation (ESC1-15)
AZURE = "azure"             # Entra / Azure RM
SESSION = "session"         # depends on a live login (decays, see freshness)


@dataclass(frozen=True)
class EdgeProfile:
    viability: float       # 0.0 (useless) .. 1.0 (free / guaranteed)
    detection: float       # 0.0 (silent) .. 1.0 (screams)
    category: str
    note: str = ""


# viability = P(success | prerequisites met). detection = noise / SOC visibility.
PROFILES: dict[str, EdgeProfile] = {
    # --- structural (free, do not consume viability) ----------------------
    "MemberOf":        EdgeProfile(1.0, 0.0, STRUCTURAL, "group membership"),
    "Contains":        EdgeProfile(1.0, 0.0, STRUCTURAL, "OU/container hierarchy"),
    "GetChanges":      EdgeProfile(1.0, 0.0, STRUCTURAL, "DCSync component"),
    "GetChangesAll":   EdgeProfile(1.0, 0.0, STRUCTURAL, "DCSync component"),
    "AZHasRole":       EdgeProfile(1.0, 0.0, STRUCTURAL, "Entra role assignment"),

    # --- dominance (object / credential takeover) -------------------------
    "DCSync":             EdgeProfile(0.95, 0.85, DOMINANCE, "full hash dump; EID 4662, very loud"),
    "GenericAll":         EdgeProfile(0.95, 0.30, DOMINANCE, "total object control"),
    "GenericWrite":       EdgeProfile(0.90, 0.30, DOMINANCE, "write attributes -> takeover"),
    "WriteDacl":          EdgeProfile(0.85, 0.35, DOMINANCE, "rewrite DACL then escalate"),
    "WriteOwner":         EdgeProfile(0.85, 0.35, DOMINANCE, "take ownership then escalate"),
    "Owns":               EdgeProfile(0.90, 0.30, DOMINANCE, "object owner"),
    "AllExtendedRights":  EdgeProfile(0.85, 0.35, DOMINANCE, "includes force-password-reset"),
    "ForceChangePassword":EdgeProfile(0.80, 0.55, DOMINANCE, "password reset; detectable"),
    "AddMember":          EdgeProfile(0.90, 0.40, DOMINANCE, "add to privileged group"),
    "AddSelf":            EdgeProfile(0.85, 0.40, DOMINANCE, "self-add to group"),
    "AddKeyCredentialLink":EdgeProfile(0.90, 0.20, DOMINANCE, "Shadow Credentials/PKINIT, quiet+reliable"),

    # --- lateral movement / execution ------------------------------------
    "AdminTo":     EdgeProfile(0.85, 0.30, LATERAL, "local admin on host"),
    "HasSession":  EdgeProfile(0.60, 0.15, SESSION, "needs live session -> decays (freshness)"),
    "CanRDP":      EdgeProfile(0.40, 0.45, LATERAL, "needs creds + reachability + EDR"),
    "CanPSRemote": EdgeProfile(0.50, 0.45, LATERAL, "WinRM; needs creds"),
    "ExecuteDCOM": EdgeProfile(0.45, 0.50, LATERAL, "DCOM exec; fragile, noisy"),
    "SQLAdmin":    EdgeProfile(0.70, 0.40, LATERAL, "sysadmin on MSSQL -> xp_cmdshell"),

    # --- Kerberos delegation ---------------------------------------------
    "AllowedToDelegate": EdgeProfile(0.80, 0.45, DELEGATION, "constrained delegation (S4U2Proxy)"),
    "AllowedToAct":      EdgeProfile(0.85, 0.35, DELEGATION, "RBCD; reliable, quiet-ish"),
    "Unconstrained":     EdgeProfile(0.90, 0.25, DELEGATION, "captures TGTs; silent jackpot"),

    # --- AD CS escalation (ESC1-15) --------------------------------------
    "ADCSESC1":  EdgeProfile(0.90, 0.40, ADCS, "arbitrary SAN; ~5 min with Certipy"),
    "ADCSESC2":  EdgeProfile(0.80, 0.40, ADCS, "any-purpose EKU template"),
    "ADCSESC3":  EdgeProfile(0.80, 0.40, ADCS, "enrollment agent abuse"),
    "ADCSESC4":  EdgeProfile(0.90, 0.45, ADCS, "template control -> build your own ESC1"),
    "ADCSESC5":  EdgeProfile(0.60, 0.45, ADCS, "PKI object ACL (environmental)"),
    "ADCSESC6":  EdgeProfile(0.85, 0.40, ADCS, "EDITF_ATTRIBUTESUBJECTALTNAME2"),
    "ADCSESC7":  EdgeProfile(0.75, 0.45, ADCS, "CA officer/manage rights"),
    "ADCSESC8":  EdgeProfile(0.80, 0.70, ADCS, "NTLM relay to web enrollment; loud"),
    "ADCSESC9":  EdgeProfile(0.70, 0.45, ADCS, "no security extension"),
    "ADCSESC10": EdgeProfile(0.70, 0.45, ADCS, "weak cert mapping"),
    "ADCSESC11": EdgeProfile(0.70, 0.55, ADCS, "ICertPassage relay"),
    "ADCSESC13": EdgeProfile(0.75, 0.40, ADCS, "OID group link"),
    "ADCSESC15": EdgeProfile(0.80, 0.45, ADCS, "EKUwu / app policies"),

    # --- Azure / Entra ----------------------------------------------------
    "AZGlobalAdmin":            EdgeProfile(0.95, 0.40, AZURE, "tenant takeover"),
    "AZPrivilegedRoleAdmin":    EdgeProfile(0.90, 0.40, AZURE, "escalate to Global Admin"),
    "AZUserAccessAdministrator":EdgeProfile(0.85, 0.40, AZURE, "grant self any RM role"),
    "AZOwns":                   EdgeProfile(0.85, 0.35, AZURE, "owns app/SP/resource"),
    "AZAddSecret":              EdgeProfile(0.85, 0.35, AZURE, "add app/SP credential -> takeover"),
    "AZAddOwner":               EdgeProfile(0.85, 0.35, AZURE, "add self as owner"),
    "AZMGAddSecret":            EdgeProfile(0.85, 0.40, AZURE, "Graph app credential"),
    "AZMGGrantAppRoles":        EdgeProfile(0.85, 0.45, AZURE, "grant app roles via Graph"),
    "AZRunsAs":                 EdgeProfile(0.80, 0.40, AZURE, "managed identity / automation"),
    "AZVMContributor":          EdgeProfile(0.70, 0.50, AZURE, "run command on VM"),
    "AZVMAdminLogin":           EdgeProfile(0.70, 0.45, AZURE, "admin login to VM"),
    "AZKeyVaultContributor":    EdgeProfile(0.75, 0.45, AZURE, "read vault secrets"),
}

# Defaults for unknown edges (e.g. third-party OpenGraph schemas). Conservative:
# unknown viability, unknown noise.
DEFAULT_PROFILE = EdgeProfile(0.50, 0.50, LATERAL, "unknown edge type")

# Edges whose viability depends on a recent session/login.
SESSION_EDGES = {"HasSession"}

# Edges that cross from non-privileged AD into the cloud control plane.
TRUST_BOUNDARY_EDGES = {"SyncedToEntraUser", "SyncedToADUser"}


def profile(kind: str) -> EdgeProfile:
    return PROFILES.get(kind, DEFAULT_PROFILE)


def weight(kind: str) -> float:
    """Backwards-compatible viability lookup."""
    return profile(kind).viability


def detection(kind: str) -> float:
    return profile(kind).detection


def is_structural(kind: str) -> bool:
    return profile(kind).category == STRUCTURAL
