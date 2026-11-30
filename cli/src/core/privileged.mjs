// Privileged column names, shared by check B and the ledger (30 Nov 2026). A column whose name matches is one a
// normal user must not choose: a role or admin flag, a plan, credits or balance, an approval, an account status.
// Regexes run only on names of 63 characters at most. Round 12 (30 Nov 2026) added names generated apps use for
// credits and limits (credits_remaining, free_credits, generations_left, membership_tier, verification_status);
// they are anchored, so credit_card_* doesn't match.
export const ROLE_COLS = /^(role|roles|user_role|user_roles|app_role|member_role|account_role|user_type|account_type|is_admin|admin|is_super_admin|is_superadmin|super_admin|superadmin|is_superuser|superuser|is_staff|is_moderator|permissions|access_level|permission_level)$/;
export const MONEY_COLS = /^(plan|plan_type|plan_id|plan_name|tier|subscription|subscription_[a-z0-9_]{1,40}|is_pro|is_premium|premium|is_paid|has_paid|is_subscribed|is_vip|credit|credits|credit_balance|ai_credits|balance|wallet_balance|tokens_remaining|token_balance|usage_limit|quota|quota_[a-z0-9_]{1,40}|payment_status|paid|trial_ends_at|premium_until|max_[a-z0-9_]{1,40}|credits_[a-z0-9_]{1,40}|[a-z0-9]{1,20}_credits|coins|coin_balance|points_balance|(generations|messages|requests|images|tokens|uses|queries|searches)_(left|remaining)|membership_(tier|level|type|plan)|account_(tier|level)|user_(tier|level)|is_unlimited|has_lifetime_access|lifetime_access)$/;
export const APPROVAL_COLS = /^(approved|is_approved|approval_status|verification_status|verified|is_verified|kyc_[a-z0-9_]{1,40})$/;
export const STATUS_COLS = /^(status|account_status|user_status|profile_status|member_status)$/;
export const PRIV_NAME = (k) => typeof k === "string" && k.length <= 63 && (ROLE_COLS.test(k) || MONEY_COLS.test(k) || APPROVAL_COLS.test(k) || STATUS_COLS.test(k));
// A column of a table Rolelock has no schema for (no migration creates it): the fixed names, or a name with a part
// that says role, ownership, access, money, approval or tenancy (is_owner, org_role, team_id, access_level...). Used
// only where the schema is unknown (30 Nov 2026, H413-V4/V5); with a schema, check B's own categories decide.
const PRIV_TOKEN = /(^|_)(roles?|admins?|owners?|superusers?|staff|moderators?|permissions?|privileges?|plans?|tiers?|credits?|balances?|quotas?|approved|approvals?|verified|status|levels?|access|clearance|kyc|premium|pro|paid|subscriptions?|scopes?|grants?|orgs?|organi[sz]ations?|teams?|tenants?|workspaces?|groups?|memberships?)(_|$)/;
export const looksPrivileged = (k) => typeof k === "string" && k.length <= 63 && (PRIV_NAME(k) || PRIV_TOKEN.test(k.toLowerCase()));
// auth.users.raw_app_meta_data is privileged too: the token's app_metadata claim is built from it (H4-2).
export const isPrivilegedColumn = (tableKey, column) => PRIV_NAME(column) || (column === "raw_app_meta_data" && (tableKey == null || String(tableKey).endsWith("users")));
// Values a user may hold without any privilege (check B's vocabulary; the ledger's literal proof, 30 Nov 2026). Any
// other literal written to a privileged column is a privileged fixed value ('admin', 'pro', true, 1000).
export const SAFE_VALUES = /^(user|users|member|members|free|basic|viewer|guest|pending|unverified|unapproved|rejected|none|customer|client|student|reader|inactive|disabled|banned|suspended|draft|new|regular|default|public|false|f|0|no|off|unpaid|expired|cancelled|canceled|trialing_ended)$/i;
// Does this relation have a privileged column, or might it (columns not all known)?
export const hasPrivilegedColumn = (rel) => !rel || rel.columnsComplete === false || [...(rel.columns?.keys?.() ?? [])].some((c) => isPrivilegedColumn(rel.key, c));
