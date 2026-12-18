# The trust boundary — what Allodium can and cannot see

This is the central promise of the product, stated plainly and backed by code
you can read in this repository. It is an **explicit, testable invariant**, not
a marketing slogan. If any statement here is not true of the code, that is a
**security bug** — please report it (see [SECURITY.md](../SECURITY.md)).

Allodium is a managed, Databricks-style lakehouse: the **vendor hosts the
control plane** (UI, identity, orchestration), and **you run the data plane** in
your own environment: your `terraform apply` sets it up, and an updater in
your cluster installs it from signed releases. The trust boundary is defined by
**what data is allowed to cross into the vendor control plane
(`allodium-controlplane`)** — not by who operates what, and not by availability.

## What MAY cross into the vendor control plane

Because identity and management are vendor-hosted, the control plane necessarily
holds:

- Tenant/workspace config, the per-tenant URL, and customer-chosen
  workspace/warehouse **names**.
- Warehouse desired state — **compute shape only** (size, KEDA autoscaling
  bounds, replica counts). **No table references.**
- Tool session desired and observed state: the owner, the tool, its size,
  its idle timeout, its phase, and the fixed code `idle` when the agent
  stopped it for idleness. **No notebook content, cell code, outputs, or
  activity times.**
- Service accounts, the machine identities dbt, JDBC drivers and BI tools
  use: each one's client ID, display name, whether it is enabled, and up to
  two salted hashes of its secret with their expiries, in desired state;
  the auth gateway's public signing keys, and when and from which client IP
  each account was last used, in observed state. **Never a secret, a token
  or a private key.** See [Machine clients](#machine-clients).
- Compute usage telemetry, for metering and billing.
- **Customer user identities** (usernames / emails, via the broker login flow)
  and **management actions** (who started / stopped / scaled what — the audit
  log).

## What MUST NEVER cross into the vendor control plane

- **Query text, query data, or query results.**
- **Table / schema / column metadata** — the Polaris catalog stays wholly in the
  data plane. (This is stricter than Databricks Unity Catalog, where catalog
  metadata is vendor-hosted.)
- **Catalog grants.**
- **Credentials to customer storage or data.**

## Why the data boundary is *hard*, not merely policy

The data/table boundary is enforced **structurally**, by where the wires go —
not by a promise to behave:

- The **query data path is browser/BI → data plane, direct.** Query traffic and
  results never transit the control plane.
- The **catalog never leaves the data plane.** Polaris and its metadata live
  entirely in your environment.
- The **agent streams upward only compute usage + observed state.** It reconciles
  a compute-shape desired state; it has no channel and no code path to read or
  forward query data, catalog metadata, grants, or storage credentials.
- **Data access is authorized by tokens our sign-in service issues**, one
  audience per workspace, each DPoP-bound to a key the user's browser holds,
  and verified in the data plane. When you connect your IdP, it authenticates
  the user at sign-in; either way, the data plane does not trust your IdP
  directly. What that asks you to trust
  us with is set out in
  [What you trust us with: who issues data-plane tokens](#what-you-trust-us-with-who-issues-data-plane-tokens).

**Rendered, never received.** The workspace app is served by the control
plane, but it runs in your user's browser, and the browser fetches query
results, catalog metadata and notebooks from the data plane directly, through
the gateway: the workspace calls `<service>.<domain>`, whose CORS policy admits
the workspace's origin and no other, and a notebook opens at its own tool host
behind the same gateway. The control plane doesn't proxy any of it, no link
the workspace makes sends it there, and its servers never read, render, store
or log it. The workspace's own pages carry catalog, schema, table and role
names only in the URL's fragment, which the browser never sends; a bookmark
saved from an older version of the workspace may still hold names in its
path, which the server never renders and reads only to send you back to it
after sign-in. The one data-plane exchange
the control plane relays is the one that issues the workspace its access
token, and that token is useless without a key the browser generated and
can't export. Query text is your data too. Query history lives in the
data plane's query log: kept in your data plane, under the retention you
set, and readable by each user for their own queries and, for everyone's,
by the users whose `allodium_roles` names `compute:monitor`,
`compute:manager` or `workspace:admin`. The workspace reads it straight from the data plane,
at `query-log.<domain>` behind the gateway; the control plane never relays
or stores it. The SQL editor keeps its worksheets, and for now its own
copy of the history, in the browser's local storage. Every link into the
editor hands it a query through the browser's session storage, never in a
URL. Trino keeps recent queries in the coordinator's memory, in your
cluster. The live view of a warehouse's
running queries is visible to every user who may reach the warehouse, and
the gateway forwards a request to a warehouse only when its token's
`allodium_roles` names `compute:user`, `compute:manager` or
`workspace:admin`; any other user is refused with a 403, while the catalog
and the query history stay open to them. The history is narrower than the
live view: there each user reads only their own queries, and only a user
whose `allodium_roles` names `compute:monitor`, `compute:manager` or
`workspace:admin` reads everyone's. Every finished query is recorded, by an OpenTelemetry
Collector in your data plane, as one log record carrying the query text,
user, warehouse, timings, status, error, row and byte counts and the tables
read and written, never results, and kept in a database of its own in your
data plane's Postgres. The agent configures Trino to send it but never
receives it. By default the record goes nowhere outside your cluster; any
further destination is yours to choose, and nothing is sent to the control
plane. What you trust us with is the code: the workspace's JavaScript is
ours, served from our domain, and it sees what it renders, as any web UI does.
The control plane's servers are code you trust too: they hold your users'
sign-in sessions and the key that exchanges a session for a data-plane token,
so what keeps them from obtaining one of their own is their code, not the
wiring. [What you trust us with](#what-you-trust-us-with-who-issues-data-plane-tokens)
says what such a token could do, and what bounds it.
A notebook's UI is the tool's own, served by its pod in your data plane from
an image built in this repository.

In the data plane, browser traffic has **one entry point: the auth gateway.**
It checks every request's access token, and the DPoP proof that binds the
token to the browser holding its key, before routing the request to a
warehouse, at `catalog.<domain>` to Polaris, or at `query-log.<domain>` to
the query-log reader. Trino and Polaris each
validate the token again themselves, but both accept it without its proof,
so they are reachable only through the gateway and from inside the data
plane. NetworkPolicies admit traffic to the Trino coordinators only from the
gateway and the warehouses' own pods, and to Polaris only from the gateway,
the warehouse coordinators (not their workers), the agent's
catalog-credential check at start-up, Polaris's own bootstrap job and, only
in a data plane with Spark switched on, Spark Connect drivers. Polaris has
no Ingress, and nothing outside
the namespace reaches it, the control plane included. So a stolen token
without its key can't be replayed against an engine or the catalog from
outside the namespace.

Inside the namespace, your users' code runs in three places, and only one of
them reaches Polaris. Spark runs only in a data plane that switches it on
(see [Spark or row and column rules](#spark-or-row-and-column-rules)); the
rest of this paragraph is about such a data plane. Spark executors don't: the driver loads tables, plans
scans and commits, and executors read and write data files with the
object-store key alone. Spark hands its whole configuration to executors,
the Spark principal's catalog credential included, so this also keeps
executor code from using that credential against Polaris. Tool sessions don't either, and reach no Trino
coordinator except through the gateway. A Spark Connect driver does, because
it is Spark's catalog client, and it runs your users' code too: a Python
UDTF's `analyze` method or a streaming `foreachBatch` function runs in a
Python process on the driver. Code running there can read the Spark
principal's credential and act as that principal, which shares nothing
between users that Spark doesn't already (see below). That code never sees
the tokens of the cluster's users: the driver's auth-proxy verifies each
caller's token, refuses one whose `allodium_roles` names neither
`spark:user` nor `workspace:admin`, and removes it before the request
reaches Spark Connect, and
it runs with no admin interface and no hot-restart socket, through which
code in the pod could stop it and take over its port. Spark Connect itself
knows a caller only by the user name the client chose, so the auth-proxy's
access log, in the driver pod's log, is the record of who called: each line
names the verified token's username and subject, never the token. If that code gets
hold of another user's access token some other way, it can present it to
Polaris without the proof, the management API included. This is a known
gap, not a guarantee.

The query-log Collector accepts the coordinators' posts without
authentication, so a pod that could reach it could forge audit records. A
NetworkPolicy admits only warehouse coordinators to its event port, and it
applies with or without the namespace lockdown. With the lockdown on, the
Collector may send only within the namespace, where the query-log service
runs, and to the destinations you open for it. Operations telemetry and audit records never
share a pipeline: the Collector has one, for the audit records, and its own
health metrics are not records and carry no query data.

The query-log service is the store's one writer. It is its own workload and
image, built from code that shares no package with the agent, which a test
pins. It takes the Collector's records over OTLP and inserts each one into
`query_log.records`, in a database of its own, `query_history`, in the data
plane's Postgres. Like the Collector, it accepts records without
authentication, so a NetworkPolicy admits only the Collector's pods to it,
with or without the namespace lockdown, and with the lockdown on it is the
one pod besides Polaris that may leave the namespace for Postgres. It
answers only once a batch has committed, and the Collector retries anything
unanswered from its disk queue, so a restart of the service loses nothing.
A retried record is still stored once: a trigger on the table skips a
record identical to one already stored, and its function runs as
`query_log_maintainer`, which owns the table, so it can look for the first
copy. The service connects as `query_log_writer`, a role that may insert
into that table and do nothing else: it can't read, update, delete or
truncate rows, or call the trigger's function. The trigger compares the
query's text, user, state and start and end times as well as its ID, so
a row that role inserts first under a predicted query ID can't suppress the
real record without its exact content; the real one is stored beside it.
An insert's row count does tell that role whether an identical record is
already stored, and by holding the lock the trigger takes for a query ID it
can delay that query's record: the service answers 503 after its insert
timeout and the Collector retries, so the record is late, never lost. `query_log_reader` may only read the rows, and only the
query-log reader connects as it. `query_log_maintainer` owns the
table and its monthly partitions. A daily job in the storage namespace
connects as it to create the coming months' partitions and to drop each
month whole once every row in it is older than the retention you set
(`query_history_retention_months`, 12 by default). That is the only way rows
leave; no code deletes a row. No role connects to any database but its own:
every database refuses connections by default, and each role is granted only
its own. Polaris connects as `polaris`, which owns the catalog's database
and nothing else, so Polaris can't read the history and the store's roles
can't read the catalog. The Postgres superuser's password is held only in
the storage namespace, where Postgres runs, and only one job connects with
it: the setup that runs on each install and upgrade to create the roles,
databases and grants. The compute namespace, where your users' code and the
agent run, holds three Postgres credentials: Polaris's, the writer's and
the access-rule verifier's (see the access-rule store below). None can read
the history. Postgres admits only Polaris, the query-log service, the
gateway's pods, the query-log reader and those two storage-namespace jobs.

The query-log reader is the history's one reader, and the only way to it is
the gateway. It runs the query-log service's image, in the storage
namespace beside Postgres, so the reader's credential is never in the
namespace the agent can start pods in. A browser asks it at
`query-log.<domain>`, where the gateway checks the token, its DPoP proof and
the origin, as it does for a warehouse, and forwards one read-only path and
nothing else; CORS admits the workspace's origin alone, with credentials
off. The reader verifies the forwarded token again against the issuer's
keys and decides from the token alone whose queries it may return: the
caller's own, matched on the token's subject, or every user's when the token's `allodium_roles` claim names
`compute:monitor`, `compute:manager` or `workspace:admin`. No filter, cursor or header widens that, and every page
is bounded in size and time span. NetworkPolicies isolate the reader's pods:
only the gateway's pods may reach it, and it may reach only Postgres, the
cluster DNS and, for the issuer's key set, the control plane's endpoint
addresses you list on its port. A search's text travels in the request's
URL, so your ingress controller's access log, in your cluster, can record
it; the gateway and the reader log neither it nor any query text. The agent renders the gateway's route
to it, as it renders every route, but never calls it and never receives a
record: no query history crosses its connection to the control plane.
These are realm roles, so a role that shows a user everyone's history in
one workspace shows it to them in every workspace of the tenant.

With warehouse authentication on, which the Terraform module always sets
up, a warehouse runs each query as the user its token names, and no one else.
Trino takes that user's name from the token's `preferred_username`, the
username a user can't change themselves: their email for a password user,
or their login at your identity provider, normally the UPN. It is what
`current_user` returns, so it is what your row rules compare against; a token
without one is refused. The query log records each query under that name and
under the token's subject, which the gateway hands Trino as the query's trace
token, and a user's own history is matched on the subject, so it stays theirs
when their username changes, and doesn't pass to a later user who gets the
same name.
The gateway strips Trino's user-override headers, and Trino itself refuses
any request or `SET SESSION AUTHORIZATION` statement that asks to run as
another user. Apart from that, from shutting a node down, from a definer
view's run for anyone but its owner (see below), and from your own row
filters and column masks (see the access-rule store below), Trino allows
every operation, because which tables a user may read or write is decided in
your Polaris catalog, not by a second policy in the engine. That rule is a
fixed policy, built into the agent, which Trino asks for every decision from
an OPA sidecar inside the warehouse's coordinator pod. The sidecar receives
the user's token with each request, so the policy can read the user's groups,
but only over the pod's loopback; it logs no request, and when it cannot
answer, Trino fails the query rather than run it unchecked. The sidecar
answers only Trino's decision queries and the kubelet's health probes, so
another container in the pod can neither change the policy nor read its data
or your rules.

The warehouse reads the catalog as that user too. The gateway hands Trino
the user's verified token, replacing any the browser sent, and Trino
presents it to Polaris for the query's catalog calls, so your Polaris grants
decide which tables each user can load through SQL. With vended
credentials (below), reading a table's data needs `TABLE_READ_DATA`, and
metadata-only grants are not enough to query it. A
write must commit while the user's token is still valid. The warehouses' own
Polaris principal, which Trino needs to initialise the catalog, holds no
grants: the data plane's bootstrap revokes any it finds on every install and
upgrade.

What reaches Polaris as the user, precisely. Apart from the three cases
below, every catalog call a query makes carries that query's user's token:
listing schemas, tables and views, loading a table with its storage
credentials, loading a view, and creating, committing to, renaming and
dropping tables and views. Trino keeps a separate catalog session for each
query, named by the user and the query, so no query uses the token of
another, not even an earlier query of the same user, and Polaris's answer
for a table is kept for that query alone. Token refresh is turned off, so
the user's token is never swapped for another identity partway through a
query.

Three cases carry no user's token, and each fails closed:

- **The catalog's start-up** authenticates as the warehouse principal and
  reads only the catalog's configuration.
- **Renewing a table's storage credentials**, which the node reading the
  files does near their expiry, uses the warehouse principal (see vended
  credentials below).
- **A definer view's body**, when anyone but its owner reads the view (see
  below), has no token. Trino runs it under the owner's name alone, and the
  catalog client asks the catalog's token endpoint to exchange an unsigned
  token naming the owner for a real one. Polaris refuses, and the client
  fails the call there: it does not retry with the warehouse principal's
  credential, so the body makes no catalog call at all.

The first two, and any future Trino release that falls back to the
catalog's own credential when a query has no token, rest on the warehouse
principal holding no grants, so Polaris refuses whatever it asks for.
**Never grant that principal anything**: those calls would then read as the
warehouse, with no user's grants applied.

The definer view rests instead on that refused exchange, and so on two
conditions:

1. **Polaris refuses the exchange.** Polaris exchanges only an access token
   it issued and signed itself. The token Trino sends is typed as a plain
   JWT, not an access token, and is unsigned, so Polaris answers
   `invalid_request`. **Never let Polaris trust the
   warehouse to speak for users**, by token exchange or by a future
   privilege that marks an engine as trusted.
2. **The exchange goes to Polaris.** The warehouse's catalog configuration
   sets `iceberg.rest-catalog.oauth2.server-uri` to Polaris's own token
   endpoint, `<catalog URI>/v1/oauth/tokens`. It is set rather than left to
   the client's default because Polaris hands the catalog's properties to
   the client as defaults, so without it whoever may edit the catalog in
   Polaris could move the endpoint; the warehouse's setting takes
   precedence. **Never point it at an identity provider or proxy** that
   would honour the exchange. A unit test on the rendered catalog
   configuration fails if the endpoint moves or is left unset.

If either condition broke, a definer view's body would run with its owner's
grants for every reader, and the owner is only a name the view records:
anyone who can write the view can set it to any user. So the warehouse's
OPA policy (above) refuses that run itself, whatever Polaris answers. Trino
starts a definer view's body under the owner's name with no token, and
when the reader is not the owner it checks the body's reads as the owner
creating a view that reads them; the policy refuses every such check that
carries no token. It never reads the owner the view records, so a forged
owner changes nothing. A view whose body reads no table at all (`SELECT
1`) has nothing to refuse and returns its constant. The owner's own reads
of their definer view are not refused by the policy: they are the
owner's, under the owner's own token.

The `sql-access` journey reads Polaris's own access log to check that each
call a user's query makes on the journey's tables reaches Polaris under that
user's principal and never the warehouse's, and that Polaris refuses the
warehouse principal's credential on the same tables. The journey reads its
definer view as users other than its owner, so a client that fell back to
the warehouse principal after the refused exchange would fail that check.

Views follow the same rule. A view created with `SECURITY INVOKER` runs
with the reader's token, so through it a reader sees exactly what their own
grants let them read directly, and anyone whose grants cover the view and
its tables can query it. Trino creates a view as `SECURITY DEFINER` unless
the statement says otherwise, and has no setting to change that default;
dbt does the same unless a model sets `view_security: invoker`. A definer
view runs as its owner, but Trino starts that run under the owner's name
alone, without a token. Polaris refuses to exchange one for it (see
above), so it makes no catalog call and every reader but the owner gets
`INVALID_VIEW`. The owner's own queries still
work, because the catalog session of their query already holds their token,
but only while their username is still the name the view recorded when it
was created: after a rename, the owner gets `INVALID_VIEW` too, until the
view is created again.
This fails closed on purpose: a definer view never lets a reader borrow its
owner's grants, and a reader's query never picks up a token from any query
the owner ran. So create views with `SECURITY INVOKER`, and set
`+view_security: invoker` in a dbt project.

By default the warehouses hold no storage key either. For each query,
Polaris vends credentials scoped to the table, read-only unless the user may
write it, so a user's grants decide which files they read as well as which
tables they load. A warehouse with vended credentials caches no table
files, since a cached file would be served without the credentials that
scope the read. Trino renews those
credentials near expiry with the warehouse's own principal, which holds no
grants, so a single read that runs longer than the credentials' lifetime
(about an hour) fails rather than continuing. Catalog-only mode, for object stores without STS, keeps a
bucket-wide key in the warehouses: there Polaris still enforces which tables
a user can load, but file reads are not scoped. Spark, where it is switched
on, holds a bucket-wide key of its own and is not a boundary between users.

On the catalog host the gateway forwards only the writes the workspace UI
makes. It forwards a table commit only when the commit changes table
properties, and never the properties that set where a table writes its
files. A snapshot commit, a multi-table transaction, a table register or an
Iceberg table create through that host is refused, and so is any endpoint
the gateway doesn't know. For the writes whose body names locations or file
references (a table commit, a namespace or generic-table create, a catalog
update) the gateway checks the whole body against what the UI sends, and
it refuses any body over 256 KiB unread. Warehouses commit to Polaris
inside the data plane, and their Trino keeps off both procedures that adopt
existing files (`add_files`, with `add_files_from_table`, and
`register_table`): the catalog configuration sets them off explicitly, so a
change of Trino's default doesn't turn them on, and a test pins the lines.
`unregister_table` stays: it is a drop that keeps the files, and Polaris
decides it like any drop. So no path
through the gateway or a warehouse can point a table at another table's
files, which Polaris alone would not stop: it checks the locations a commit
sets, not the files its snapshots list.

Rules are attached to table names, so the gateway also refuses a table
rename on the catalog host whose source or destination has a row filter or
a column mask, matching names the way the warehouses do (case-insensitively,
namespace levels joined with a dot), the same two renames Trino refuses. It
reads the access-rule store for each rename, and a store it can't read
refuses the rename rather than let it through. Iceberg has no namespace
rename, so renaming a table is the only way a name changes through the
gateway.

Spark, where it is switched on, can commit such references. Iceberg's Spark
extensions make `add_files`, `register_table` and `rewrite_table_path`
callable, and Spark reaches Polaris directly, not through the gateway. That
adds nothing today, because Spark holds a bucket-wide key of its own and is
not a boundary between users.
If Spark moved to scoped credentials, the gateway's guard alone would not be
enough.

The gateway also keeps Polaris's principals in step with the groups in each
user's token: after verifying a request, its verifier creates the signed-in
user's Polaris principal and sets that principal's role assignments from the
token's `groups` claim. For a group in the user's token that has no principal
role yet, it also creates one, marked as standing for that group and
holding no grants, so the group grants nothing until someone grants its
role. The catalog admin
group, the one group with a role from the first install, is chosen in your
own Terraform configuration and its role created by the data plane's Polaris
bootstrap job; the control plane neither stores nor issues it. That is true
of the group's name. Who is in it comes from the `groups` claim, which the
sign-in realm writes (see
[What you trust us with](#what-you-trust-us-with-who-issues-data-plane-tokens)). The gateway also answers the
workspace UI's catalog list: Polaris lets only `service_admin` list
catalogs, so the verifier lists them and returns only those the user's own
token may browse, asking Polaris once per catalog with that token. If any
of those checks fails, the list fails; it never returns an unfiltered one.
For both jobs the verifier holds a Polaris credential with `service_admin`,
which is full catalog administration. This is a **documented bridge**, not
the intended end state: Polaris authorizes only principals it has
stored, and has no narrower privilege for managing principals or listing
catalogs. Polaris generates the credential inside
your data plane, it never leaves it, and of the gateway's containers it is
mounted only into the verifier, not into Envoy.

The gateway's verifier also keeps your catalogs' row filters and column
masks, in the access-rule store: a database of its own, `access_rules`, in
the data plane's Postgres. A rule holds business values, such as the
region a filter keeps or the expression a mask applies, so the rules and
their history stay in the data plane: the agent never reads them and they
never cross to the control plane. The workspace UI reads and changes them
at `catalog.<domain>`, through the gateway, which checks the token, its
DPoP proof and the origin as for any catalog request. Only a caller whom
Polaris, asked with the caller's own token, grants `CATALOG_MANAGE_ACCESS`
on the catalog may change that catalog's rules. Two roles own and use the
store. `access_rules_owner` owns the database, its tables and the trigger
that records changes, and cannot log in, so no running process holds a
credential that can alter the schema or the history. The verifier connects
as `access_rules_verifier`, which may read and change rules and read their
history, and nothing else: it can't write, change or delete a history row.
The trigger writes one for every create, update and delete, in the same
transaction, with the actor the verifier names and the database's own
time. So someone who stole the verifier's password could still change a
rule under a forged actor name, but not without a history row, and could
neither backdate nor erase one. That password is mounted only into the
verifier, not into Envoy; the gateway's pods may reach Postgres only on its
port, and only with the rules API on. To check a filter or mask that a
warehouse evaluates, the verifier dry-runs its expression on one of your
warehouses' coordinators, in the same namespace, as the caller, with the
caller's own token and so the caller's own grants: Trino prepares
`SELECT (<expression>) FROM <table> WHERE false` and only analyses it,
which types the expression against the table's columns without planning
or running the query, and `WHERE false` guards it should it ever run. The
token goes to that coordinator and nowhere else. Nothing new crosses to
the control plane for any of this.

The warehouses enforce the rules. Each coordinator's OPA sidecar holds
its catalog's rules in memory and gets them from the verifier as an OPA
bundle, on a port of the verifier's own that no Ingress routes to. It
keeps one request open, and the verifier answers as soon as the rules
change, so a saved rule reaches Trino within about a second, with no
restart. The verifier reads the store at most once a second per replica,
however many warehouses there are, and keeps serving the rules it last
read if Postgres is down. Each coordinator proves which pod it is: it
presents a ServiceAccount token that Kubernetes issues for that pod alone,
for this purpose alone, valid for at most ten minutes and rotated by the
kubelet, mounted only into the OPA container. The verifier asks your
cluster's API server to check each token (a TokenReview) and accepts only
a token of the warehouses' own ServiceAccount, `allodium-warehouse`,
bound to a running pod. That ServiceAccount holds no permissions, and no
Spark or tool pod can run as it. To ask, the verifier has a token of its
own, mounted into it and not into Envoy, a cluster role that allows
creating TokenReviews and nothing else (beside it, a namespaced role to
read the one ClusterSpec; see [Machine clients](#machine-clients)), and
egress to the API server's
addresses (`api_server_cidrs`). No shared secret is involved. With the
namespace lockdown on, a NetworkPolicy also admits only warehouse
coordinators to the port. Every warehouse queries the same catalog, so
each gets exactly that catalog's rules. The `sha-256-query-local` mask is
salted per query from a key derived from a secret that only the verifier
holds, not from any credential. The salt is in the mask's SQL, so it is
in that query's plan (see below for who can see a plan).

The rules fail closed. A coordinator that has never loaded them is not
Ready, and its policy refuses every query until it has them; so does one
whose agent was installed without the setting that points it at the
verifier, and a verifier without its rule store refuses to serve any
rules rather than serve none. The verifier re-issues the rules every 20
seconds, each copy valid for 60: a coordinator that loses the verifier
keeps working on tables without rules, and refuses every query on a table
with rules once its copy is a minute old. A stored rule that no longer
parses makes its table refuse every query, never serve it unfiltered.
Postgres, the verifier or the API server being down never opens
anything, and browser traffic depends on none of them.

Trino applies the rules as each query's user. A table's row filters that
apply to the user are combined with OR into one filter: one for all
readers applies to everyone, and one for groups applies to members of any
of them, read from the token's `groups`, only from a token whose
`preferred_username` is the query's user and whose signature uses one of
the accepted algorithms. A user to whom none applies sees no rows. A
filter that is exactly `true` for a user (a group the rule leaves
unrestricted, such as your pipelines) means no filter at all for that
user, so they can also update and merge into the table, which Trino
refuses on a filtered table. A column's mask applies unless the user is in
one of its exempt groups. The filter sees the column's original values
and the mask applies afterwards, as the Iceberg specification requires. A
filter that reads another table, such as an entitlements table, reads it
with the user's own token, so each reader needs a Polaris grant on it, and
Trino lets the user read that table directly too: give it a filter of its
own (`user_email = current_user`), so that each reader sees only their
own entitlement rows. Write such a filter as a correlated `EXISTS (SELECT
1 FROM entitlements e WHERE e.region = orders.region AND e.user_email =
current_user)`. The rules API refuses `IN (SELECT …)` and the other
quantified subqueries: Trino plans them as a semi-join and runs a reader's
own conditions below it, on the rows the filter hides, so a condition
that fails, such as a cast, can show a hidden row's value in its error.
The policy also refuses the session property `allow_unsafe_pushdown`,
which would turn off the guard that keeps such conditions above the
filter's join. The nine standard Iceberg masks are written as Trino SQL
from the column's current type; a mask that no longer fits its column's
type fails the query. A table with rules has its Iceberg metadata tables
(`orders$files`, `orders$partitions` and the rest) refused, since they
carry partition values and per-file column bounds no filter or mask
reaches, and Iceberg's `table_changes` table function is refused while the
catalog has any rules. Rules are attached to names, so Trino refuses
renaming a table that has rules, renaming another table onto such a name,
renaming a column of a table with masks, and renaming a schema that holds
a table with rules.

The other ways through a warehouse to a table's data are closed or
contained, each measured on Trino 484 with a reader a rule restricts:

- **Other users' queries.** A query's text is data: its literals can be
  values a rule hides from another reader. Trino's default lets anyone list
  every user's queries in `system.runtime.queries` and kill them; the
  policy limits each user to their own.
- **Trino's own HTTP API.** The gateway forwards to a warehouse only the
  client protocol: `/v1/statement` and the paths under it that a client
  follows and cancels, and `/v1/info`. Every other path, and any path
  holding a `;`, gets a 404 from the gateway. Trino serves its query API and web UI on the same port to
  any signed-in user, and they show each of that user's queries in full:
  the plan, with the filter and mask SQL the query ran under and the
  query-local mask's salt for that very query, and the rows each operator
  read, counted before the filter removed any.
- **Catalogs.** Only the catalogs the agent configures are open:
  `lakehouse`, `tpch` and `system`. The Trino image also loads `memory`,
  `jmx` and `tpcds`; the policy refuses them. `memory` is a store inside
  the warehouse, outside every Polaris grant, where what one user writes every
  other user reads. The policy also refuses `CREATE CATALOG` and `DROP
  CATALOG`, which Trino refuses anyway while catalogs are static.
- **User-defined functions.** Inline SQL functions run like any other SQL,
  under the same rules. Catalog functions can't be created: the Iceberg
  connector has nowhere to store them. Python functions are enabled in
  Trino 484 and run in a WebAssembly sandbox inside the engine: an
  in-memory file system holding only the function's code, two environment
  variables and no secrets among them, and no sockets or subprocesses.
  None of the warehouse's files, credentials or network is reachable from
  one.
- **Table maintenance.** Trino refuses `ALTER TABLE … EXECUTE` (`optimize`,
  `expire_snapshots`, `remove_orphan_files`, `rollback_to_snapshot` and the
  rest) to every user a row filter or a column mask applies to, writers
  included. A user to whom neither applies (a filter that is exactly `true`
  is no filter) may run them, as far as Polaris lets them write the table.
- **Snapshots, history and copies.** Time travel (`FOR VERSION AS OF`) reads
  the table under its rules. A view has no metadata tables. A table can't
  be copied out of a metadata table, which is refused like any read of it,
  and the Iceberg REST catalog has no materialized views. A row's `$path`
  is shown only for rows the filter lets through.

What the rules promise is which rows and values a query returns. They
are not a barrier against a reader who writes SQL to probe the rows they
hide. Trino may evaluate a reader's own conditions on rows a filter hides
before the filter removes them, and a condition that fails there, such as
a cast of a hidden value or a division that is zero only for it, shows that
value in its error, or answers yes or no about it. The rules API's
refusal of `IN (SELECT …)` and the policy's refusal of
`allow_unsafe_pushdown` close the simplest of these, but a reader who
pins the filter's own key in their query (`WHERE region = 'EU' AND …`)
still gets their condition evaluated on the rows of that key: measured
on Trino 484, and a Trino behaviour we don't patch. We test these probes
on every Trino version we ship and record what they reveal, so a change
either way shows up. A value that must stay hidden even from such probing
needs a column mask as well: every condition a reader writes sees the
mask's output, never the stored value.

Statistics and timing are not covered either. Trino asks the policy
nothing that tells `SHOW STATS` or `EXPLAIN` apart from the query they
describe, so neither can be refused or redacted for the readers a rule
restricts. Measured on Trino 484:

- `SHOW STATS` on a filtered table shows the whole table's statistics for
  each column without a mask: its lowest and highest value, the number of
  distinct values, the fraction of nulls, and an estimate of the rows. A
  reader entitled to one row saw the highest value of rows hidden from
  them.
- `EXPLAIN` estimates rows from the same whole-table statistics, and its
  estimates and the files a scan reads change with a condition that only
  hidden rows match, so a reader can learn whether any hidden row matches
  it. `EXPLAIN ANALYZE` shows the rows each scan read.
- A masked column's statistics are those of the mask's output, never the
  stored values: a hash or a null mask shows none, a fixed value shows
  that value.
- A plan shows the filter and mask SQL, so treat a rule's text as visible
  to the readers it governs. That includes the `sha-256-query-local`
  mask's salt for that query: a reader who may create a table can run
  `EXPLAIN ANALYZE CREATE TABLE … AS SELECT` on a masked column, read the
  salt from the plan and the hashes from the table, and test guesses of
  the values offline. Against that reader the query-local hash is as
  strong as `sha-256-global`: it hides a value that can't be guessed, and
  not one that can, such as a small set of codes or a date. Hash only
  values that can't be guessed; mask the rest with a null, a fixed value
  or truncation.

Turning Iceberg's table statistics off would blank `SHOW STATS` and the
estimates for every table and every reader, cost every query the
statistics its plan is chosen by, and leave the scans and `EXPLAIN
ANALYZE` as they are, so they stay on. The rules
are enforced by the warehouses only. Anyone whose Polaris grants let them
load a table can read its files directly with the credentials Polaris
vends, which applies no row filter or mask. A rule restricts what Trino
returns; the Polaris grant still decides who may read the table at all.
Spark would apply neither, which is why a data plane has rules or runs
Spark, never both (see
[Spark or row and column rules](#spark-or-row-and-column-rules)).

Those vended credentials reach no one but the warehouses only because of
where a request can come from: from outside, the gateway never asks Polaris
for them (below); from inside, Polaris's NetworkPolicy admits only the
gateway, the Trino warehouse coordinators, the agent's start-up check and
the catalog bootstrap Job, and Spark drivers only while Spark is on. A cluster whose network plugin doesn't enforce
NetworkPolicy ignores that policy without a word, and then a pod that runs a
user's code could ask Polaris with the user's own token. So the chart runs a
canary: a pod whose labels Polaris's policy doesn't admit and whose own
egress to Polaris is open, which holds no credential. Every 30 seconds the
verifier asks it to connect to Polaris, and connects to Polaris itself to
show Polaris is up. Only while the canary can't get through and the verifier
can does the rules API accept a new rule; until the first such check, when
the canary or the verifier can't tell, and while the canary gets through, it
refuses to create or import rules, with a message saying the cluster doesn't
enforce the network policies rules depend on. Changing, removing, reading
and exporting rules stay possible. The verifier logs every change of the
canary's result, so an operator sees when enforcement stops; rules saved
before it stopped keep applying in Trino, but the files under them are no
longer out of reach. The verifier trusts whatever serves the canary's
Service, which selects pods by label, and only the agent can create pods
with labels of its choosing, as long as Spark's admission policy is on: it
keeps the pods a Spark driver starts to `spark-` labels, and without it a
driver could start a pod posing as the canary. One install setting, the Terraform module's
`allow_rules_without_network_policy_enforcement`, makes the rules API
accept rules regardless. It exists for test clusters whose network
plugin doesn't reliably enforce NetworkPolicy (kind's default, kindnet,
polices some pods some of the time), is off by default, and is read only
by the verifier at start-up: nothing in the workspace or the control plane
can set it.

Where Spark is switched on, it runs your users' code, so it gets no way
around the gateway either. A Spark Connect driver starts its own executor
pods, and that is the only
thing it may do with the Kubernetes API: its Role covers pods and nothing
else, so no ConfigMaps, Secrets or Services. Executors run as a separate
ServiceAccount with no permissions and no API token. Because RBAC can't say
*which* pods, the agent chart also installs a ValidatingAdmissionPolicy for
each tenant namespace (needs Kubernetes 1.30+). It admits a pod from the
driver only if the pod looks like a Spark executor: it runs as the executor
ServiceAccount without a token, carries only `spark-` labels including
`spark-role: executor`, uses only `emptyDir` volumes, reads no Secret or
ConfigMap through its environment, takes nothing from the host (host
network, PID or IPC, host ports, `nodeName`), runs no container privileged
or with added capabilities, sets `allowPrivilegeEscalation: false` and drops
`ALL` capabilities on every container, carries exactly the executor
PriorityClass `allodium-spark-executor.<namespace>` (value 0, never preempts),
sets CPU and memory limits on every container with requests equal to them,
and sets no pod-level `spec.resources`. Every executor must have
exactly one owner reference, to the driver pod that creates it (matched by
name and UID from that pod's ServiceAccount token), so Kubernetes deletes
executors with their driver even when the agent is down. The driver may
update only executor pods, may delete only the executors it created, may
not change owner references, and may not evict or bind any pod. So code
running in Spark can't start a pod that passes for the gateway and slips
past the NetworkPolicies above, and can't mount the namespace's Secrets
(Polaris's credentials among them, the warehouses' and Spark's catalog
credentials included: those reach Trino and the Spark driver only by
reference to Polaris's Secret, never through a ConfigMap, and the agent
container names that Secret without holding either credential). It can't
delete the gateway, Polaris or Trino either: not directly, and not through
preemption, because the executor class has `preemptionPolicy: Never`, so the
scheduler never evicts another pod to make room for an executor. Because
executors name that class, a `globalDefault` PriorityClass on your cluster
does not apply to them. Node selectors, affinity and tolerations are not
restricted.

Nor can that code start executors without bound and run up your cloud bill.
A ResourceQuota in the namespace, scoped to the executor PriorityClass, caps
how many executors, and how much CPU and memory, all of the tenant's Spark
clusters hold at once (module input `spark_executor_quota`; drivers,
warehouses and tool sessions are not counted). The quota refuses an executor
beyond it, and since every executor must carry the class, none escapes it.
Requests equal to limits mean an executor never uses more than it is
counted and metered for. When the quota keeps a cluster from its executors,
the agent says so in the cluster's status with executor counts and the
quota's limits, which it takes from its own config rather than by reading the
quota: compute shape, like the rest of the status.

To start those executors the driver needs the Kubernetes API over the
network, so it may reach the API server, but only at the endpoint addresses
and ports the agent uses (`api_server_cidrs`); executors may not. That reach
adds no Kubernetes permission: what the driver can do is still exactly its
Role and the admission policy above. A NetworkPolicy grants it to pods
labelled as drivers by the agent, and since the driver may create only pods
whose labels all start with `spark-`, nothing it starts can carry those
labels (the admission policy is what holds this, so it must stay enabled). The risks this accepts, all inside your data plane: code running on
a driver can read the spec of every pod in the namespace (its Role can get
and list pods), can create executor-shaped pods within the admission policy,
and can use whatever your cluster grants every authenticated identity
(`system:authenticated`). Because that code can reach every address in
`api_server_cidrs`, those must be the API server's own addresses, not a
subnet. Nothing new crosses to the control plane: the API server is your cluster's.

The agent itself gets no access to Secrets: its Role grants none, so it
can't read, overwrite or delete the credentials in its namespace through the
API. It only names them in the pods it creates, the catalog credentials, the
storage keys and Trino's internal shared secret among them. That last one is
the secret Trino's nodes sign their calls to each other with. There is one
per tenant, generated by the agent chart at install and kept on upgrade, and
it is mounted only into Trino pods. So a compromised Trino node could make
internal calls to another warehouse in the same tenant. The NetworkPolicies
already let any warehouse pod reach any coordinator, and those warehouses
serve the same users with the same catalog principal. One limit RBAC can't
close: the agent can create pods and Deployments, so it could still start a
pod that mounts a Secret by name. RBAC can't tell that pod apart from a
warehouse. The same Role would let it change the query-log Collector's
ConfigMap and Deployment, or start a pod that mounts its queue or the query-log
writer's Secret. A pod with that Secret could add rows to the history, but
not read any: the writer may only insert. The reader's Secret is in the
storage namespace, where the agent has no RBAC. The agent does control the
gateway's routes, so a compromised agent could still route an admin's
requests to a pod of its own while that admin reads the history, and reuse
the token it captured until it expires. That the agent never receives or
reads a query event is held by its code, which does none of this, not by
RBAC.

RBAC can't say which pod may take which Secret or ServiceAccount, so the
Terraform module also installs a ValidatingAdmissionPolicy on pods. It looks
at every pod created in the issuer, storage and compute namespaces, and
every change to a pod's spec, debug containers included, whoever asks: a
controller, the agent or a cluster administrator. It checks that:

- a pod that takes the issuer's token-signing key, through a volume, an
  environment variable or an image pull Secret, runs only the issuer's
  verified image digests in every container;
- a pod that runs under a platform ServiceAccount, such as the key
  rotator's, the agent's, the warehouses' or the Spark driver's, runs only
  the image digests verified for that component;
- a pod that takes the signing key, or runs under a platform ServiceAccount
  in the issuer namespace, runs every container from the issuer's repository,
  the one Terraform writes into the policy (see below);
- those same pods don't override a container's command or use
  exec hooks or exec probes. The key rotator's ServiceAccount, for one, can
  read the key through the Kubernetes API without mounting it;
- every container of those same pods, init and debug containers included,
  sets only environment variables whose names start with `ISSUER_`, doesn't
  use `envFrom`, and doesn't read the signing key into a variable. So the pod
  can't name another Kubernetes API server for the issuer to send its
  ServiceAccount token to, or change how the Go runtime behaves;
- those pods set `enableServiceLinks: false`. Otherwise a Service named
  `kubernetes` in the namespace would replace the API server's address;
- those pods use only Secret, ConfigMap and projected volumes, and mount them
  only under `/etc/issuer/` or at the standard ServiceAccount token path. So
  no volume can be mounted over the issuer's program or its trusted
  certificates;
- a projected ServiceAccount token is for the Kubernetes API or one of the
  two audiences the platform uses.

The verified digests are the ones signed releases list for a component, kept
in the `ImageAllowList` resource under `spec.verified`. Digests added by an
operator (`spec.extra`) are in the same resource but don't count here, and a
component with no verified digest is allowed none. The policy never reads a pod
label, because whoever creates a pod chooses its labels.

A digest says nothing about where an image comes from, so for the pods that
take the signing key, or run under a platform ServiceAccount in the issuer
namespace, the policy also compares the image's repository. It must be exactly
`<registry>/issuer`, where `<registry>` is the module's
`updater_image_registry`, or `ghcr.io/allodium-co/dataplane` when that is empty.
Terraform writes it into the policy, and neither updater pod can change it.
Updates still install by themselves, because a release changes the issuer's
digest, not its repository. On containerd, a node that already holds the same
digest under another repository's name doesn't let a pod get past this:
containerd looks an image up by repository and digest, and pulls when it
hasn't got that pair, also with `IfNotPresent`. We checked this on containerd
only. If your nodes run another container runtime, check that it does the
same before you rely on this rule.

The list holds nothing else: `spec.verified`, made again at every check from
the signed releases that are promoted or verified as installed, and
`spec.extra`. The verifier never adds a digest because a pod runs it, since
whoever creates a pod chooses its image and its labels. The policy that checks
pods in general reads both fields, for the pod's component. When a release is
revoked, when a newer one is verified as installed, or when the install is
pinned to another trusted root, the release's digests leave `spec.verified`,
unless another listed release has them; its pods are refused at their next
restart once the policies enforce. A release on hold that is installed stays
listed. That policy checks a pod when it is created or its spec changes, not
when only its labels or finalizers do, so a pod whose image has left the list
can still be cleaned up.

The release verifier doesn't take the applier's record of the installed release
on trust. The record counts only when the platform's Deployments and
StatefulSets show that release: either it is the only version they show, or they
show that an unfinished update started from it and the signed feed has the
recorded version and digest together. When they don't, the verifier adds nothing
to the list on the strength of the record and promotes no update. The sequence
it compares with a release's requirements is the signed one, and a release older
than what runs needs an approval.
The mark that an update leaves on the workloads can keep a release that is
already on the list, but can't bring one back by itself.

Two limits remain. Whoever may edit the platform's workloads can forge the
labels and annotations the verifier reads. And when the record is emptied and
the verifier restarts, the install counts as a new one: the version that
`release_version` names in Terraform is promoted without waiting.

The issuer pods the platform's charts create pass all of these. A mutating
webhook of your own, such as a service mesh or a monitoring agent that injects
a sidecar, environment variables or volumes, changes the pod before it is
checked, and the changed pod fails. That is intended: exclude the issuer
namespace from such webhooks.

The issuer holds one more rule itself: its key setup command writes the
signing key only to the Secret `issuer-signing-keys`, and refuses any other
name, so it can't be used to copy the key to a Secret these rules don't cover.

The policy doesn't judge a container's arguments, the values of `ISSUER_`
variables or what the mounted Secrets and ConfigMaps contain. So it narrows
what someone who can create pods in the issuer namespace can do with the key,
but doesn't rule out misuse: keep that permission to the administrators you
would trust with the key.

This policy refuses a pod that breaks these rules, as does the policy that
admits only image digests promoted releases list, for every pod in the
platform namespaces. An administrator can set both back to warning only,
through the module's `updater_admission_enforcement`, to recover when they
refuse pods the platform needs. The component that applies releases is held
to the same rules by a second policy, which refuses the workloads it writes
whatever that setting.

Separately, Kubernetes' Pod Security Admission does refuse pods: the issuer
namespace enforces the `restricted` level, and the storage and compute
namespaces enforce `baseline`, which among other things rules out privileged
containers, host namespaces and `hostPath` volumes.

The updater namespace has three ServiceAccounts, and none of them can read a
Secret through the API, change RBAC, impersonate anyone or open a shell in a pod
(the exact rights are in
[updater-rbac.json](../terraform/modules/data-plane/files/updater-rbac.json)):

- `release-verifier` checks signed releases. It writes `Release` objects, the
  list of verified images and Events in its own namespace. In the platform
  namespaces it only reads.
- `release-applier` installs and upgrades the platform. It may create, change
  and delete the platform's workloads, Services, ConfigMaps,
  PodDisruptionBudgets and NetworkPolicies, and may create storage claims, but
  not change or delete them. It can't change what decides a release: the
  releases, the approvals, the list of images and the install settings.
- `await-install` may read one object, the applier's record. The Job that makes
  the first `terraform apply` wait for an installed release runs as it.

Admission policies that refuse, not only warn, limit what the applier writes:

- it changes and deletes only objects that belong to the platform, so not the
  network rules Terraform set up;
- it runs only images, by digest, that a promoted release lists or that you
  allowed yourself;
- it gives the token-signing key, and the platform's ServiceAccounts, only to
  images that signed releases list for them, under the rules for pods above;
- its Services are reachable only inside the cluster;
- its NetworkPolicies open traffic only between pods of the platform's own
  namespaces, never to or from an address.

**What these limits leave open.** The updater chooses what runs in the platform
namespaces, within those policies. So an attacker who controls the applier's pod
can run and change workloads there:

- As with the agent, RBAC can't stop a workload the applier creates from
  mounting a Secret by name. Outside the issuer namespace the policies don't
  limit a container's command either, and the listed images include some with a
  shell. Such a workload can use the platform's other credentials, such as those
  of the object store and the databases.
- The attacker can change the gateway, the catalog and the access rules, and so
  open the data plane to themselves.
- What they leave behind outlasts their control of the updater. A workload they
  planted keeps running after the updater is stopped or repaired, because
  installing a release again doesn't remove objects the release doesn't have.
  A credential they read keeps working until you rotate it.
  [COMPROMISED-UPDATER.md](COMPROMISED-UPDATER.md) says what to do.
- They can't read or copy the token-signing key. They can run the issuer's own
  image with it, with settings of their choice.

That last limit rests on the list of verified images, which `release-verifier`
writes, and on the issuer's repository, which Terraform writes. An attacker who
controls the verifier's pod as well can put a digest of their own on the list.
To take the key with it, they also need an image with that digest in the
issuer's repository, so they need to be able to push there. Both pods run the
same image, so a flaw in it can give them both. Protect the updater namespace
like the issuer's, and the issuer's repository like the release signing keys.

The updater's egress is limited by address and port, not by host name,
because a NetworkPolicy can't name a host. Its pods can reach your cluster's
DNS, the addresses in `api_server_cidrs` on ports 443 and 6443, and the
addresses in `updater_feed_cidrs` on the feed's port. Any host in those ranges
is reachable, not only the API server and the release feed, so keep
`updater_feed_cidrs` as narrow as the feed allows. They have no route to the
control plane.

**What you trust the release signers with.** The updater installs what the keys
under your pinned root have signed. A release holds every part of the platform,
the agent included, so those who hold these keys decide what code runs in your
data plane. With the default update policy, patches install by themselves after
three days, and any other release waits for your approval. With `approve` or
`manual` nothing is installed before you say so.
[RELEASE-SIGNING.md](RELEASE-SIGNING.md) says how the keys are kept and what the
updater checks.

The updater namespace admits only pods that run the updater image pinned in
Terraform, also when a cluster administrator creates them. But that policy
checks the image, not who asks. Whoever can create pods there, directly or
through a Deployment or Job, or can create ServiceAccount tokens there, can act
as the applier. So can whoever may impersonate it, exec into a pod there, or
create a Secret there and read it back, because Kubernetes writes a token into a
Secret that names a ServiceAccount.

The module gives those rights to nobody, so from the module's side only a cluster
administrator has them. It can't take away what something else in the cluster was
given. Any operator that may create pods, Deployments, tokens or Secrets in every
namespace can act as the applier, and then that guarantee doesn't hold. The
External Secrets Operator's chart gives it such rights by default. Limit an
operator like that to the namespaces and accounts it needs, or trust it like a
cluster administrator.

### Machine clients

dbt, JDBC drivers and BI tools can't hold a key in a browser, so they reach
a warehouse with a service account's client ID and secret, sent as
`Authorization: Basic`. What that path accepts, and where the secret goes:

- **Basic is accepted on warehouse hosts only** (`wh-<id>.<your domain>`),
  never on the catalog host or a tool host, and only for the statement API:
  submitting a statement, polling and cancelling it through the `nextUri`
  Trino returns, and `GET /v1/info`. A Basic request with a DPoP or Origin
  header is refused, so a browser can't send one, and every refusal is the
  same 401 with no reason given. Clients never send a Bearer token
  themselves.
- **The secret stops at the gateway.** The control plane generates a
  secret, shows it once and keeps only a hash. Desired state carries each
  account's client ID, display name, whether it is enabled and up to two
  secret slots (an HMAC-SHA256 with a random salt per slot, and an expiry
  or "never"), so a secret can be rotated without downtime. Each replica of
  the gateway's verifier watches the agent's one ClusterSpec itself,
  through a role that allows reading that object and nothing else, and
  checks a secret against the hashes locally. A disabled, deleted, rotated
  or expired account is refused as soon as the agent writes the new desired
  state, on every replica, with no call to the realm. A secret of the wrong
  format or checksum is refused before anything is hashed. A replica that
  has not confirmed its view of desired state for two minutes refuses every
  Basic request with a 503, rather than keep accepting an account that may
  have been revoked.
- **The token comes from the realm, minted by the gateway.** For an
  accepted secret the verifier asks the realm for an access token with
  client credentials, as the account's `svc-<name>` client, authenticated
  by a signature with a P-256 key generated in your data plane. The chart
  generates that key at install and keeps it on upgrade, in the
  `gateway-machine-key` Secret, which only the verifier container mounts;
  the agent's role grants no access to Secrets. The private key never
  leaves your data plane: its public half goes up in observed state, and
  the control plane registers it on each `svc-*` client. The client accepts
  no other credential, so the secret is useless at the realm's token
  endpoint. The verifier checks the minted token like any other, and also
  against a machine policy: an unbound Bearer token, exactly this
  workspace's audience, an `azp` naming the client the Basic credential
  named, the hard-coded claim `allodium_machine: true` (a JSON boolean,
  which the control plane's realm configuration must emit for every
  `svc-*` client), a `preferred_username`, which Trino runs the query as
  (`service-account-svc-<name>`), and no workspace admin role. Trino then gets it exactly
  as it gets a browser user's token, and the identity sync gives the
  account's subject its Polaris roles from its groups.
- **The cache is per replica.** A minted token is reused for at most five
  minutes, keyed by an HMAC of the client ID and secret under a key each
  replica draws at start-up and never shares. The secret is checked against
  desired state on every request before the cache, and a change to an
  account evicts its tokens on every replica, each through its own watch. A
  mint already in flight when a revocation lands is still served to the
  requests waiting for it, for at most one mint timeout (five seconds). If
  the realm is down, a replica keeps serving a cached token until it
  expires; a revocation still evicts it first.
- **What goes up**: the gateway's public key set, and each account's last
  use, the time and the client IP your ingress reported. The agent reads
  both from each verifier replica's internal port, which only the agent may
  reach.
- **Not yet**: throttling failed attempts per client IP. Every Basic
  request reaches the local check. Secrets carry 256 bits of entropy, so
  guessing one is not the risk; load is, and the format check runs first to
  keep a junk secret cheap.

### Spark or row and column rules

A data plane runs Spark Connect clusters or has row and column rules, never
both. Spark is opt-in per data plane: a setting in your own Terraform
configuration (`spark_enabled`), off by default, which the control plane
can't change. A Spark cluster holds a storage key that opens the whole
bucket and a Polaris principal that can manage every table's content, and
the user code a driver runs can read both. No row filter or column mask
holds against someone who can start a Spark job, so the data plane does not
let the two coexist.

Spark has a storage key of its own, separate from the one Polaris holds, so
retiring Spark's key never touches the catalog. Only Spark pods are given
it, and only while Spark is on. With Spark off, the agent stops every
running Spark cluster and starts none, the Polaris bootstrap job removes
the Spark principal and its roles, and Polaris admits no connection from a
Spark driver.

The rules API refuses to create, change or import a rule until Spark is
off, the Spark principal is absent from Polaris, and, if a retired Spark key
is configured, that key is dead at the object store. It checks all three on
every such write. Stopping the clusters does not take back a key that user
code already copied, so the verifier tests the key itself: it signs one
request to the bucket with it that lists nothing, and counts the key as
dead only when the object store answers that the key is unknown or its
signature invalid. A key that authenticates, even one denied the request,
counts as live, and an answer the verifier can't read refuses the write.
Reading, exporting and deleting rules always work: deleting every rule is
how a data plane goes back to Spark. The check runs only while the retired
key is configured, so removing that setting before the key is rotated skips
it.

To test that key, the gateway holds it, mounted only into the verifier, and
may reach the object store's addresses, only while Spark is off and a
retired key is configured. At any other time the gateway holds no storage
key and has no route to the object store. The request reads and writes no
data.

With Spark on, the agent asks the verifier one yes-or-no question before it
starts a Spark cluster, on a port that only the agent may reach: may Spark
start? The answer is yes only when Spark is on and no catalog has a rule.
The answer stays in the data plane. A no, or no answer at all, refuses the
start, and the agent reports every refusal, and a cluster stopped because
Spark is off, to the control plane with one and the same generic message.
So the control plane learns neither whether Spark is switched off nor
whether a catalog has rules.

### Tool hosts

A tool, such as a user's notebook UI, runs as one pod per tool session and is
reached at its own host, `t-<sid>.<tools domain>`, under a domain kept apart
from the data plane's (see [Tool hosts are on another site from
sign-in](#tool-hosts-are-on-another-site-from-sign-in)). The pod runs that user's code
with its own login turned off and holds the user's token, so **reaching its
host is the same as holding the user's identity**. The gateway is the whole
boundary in front of it, and it works differently from the warehouse and
catalog hosts:

- **Sign-in is by a single-use code.** The workspace asks the gateway for a
  code with the user's DPoP-bound token, which the gateway verifies first.
  The code is valid for 30 seconds, can be spent once, and is bound to the
  session ID and to the user the token names. The workspace opens the tool
  host with it. The gateway keeps no list of tool sessions, so it doesn't
  check ownership when it issues a code. It checks when the code is spent:
  the user must be the owner named on the tool's route, which the browser
  can't influence. The code travels in the `__allodium_code` query
  parameter, so every other parameter, an OAuth callback's `code`
  included, belongs to the tool and reaches the pod: the gateway never
  reads it as a sign-in code. A code in `__allodium_code` signs in even
  over a live session, so reopening the tool from the workspace signs in
  again. If the session store can't be read while the cookie is checked,
  the gateway answers 503 and spends nothing.
- **A code says whether it is for a frame.** The workspace can show a tool
  inside its own page, in an iframe. For that it asks for a code made for
  a frame, and the gateway records that in the code when it issues it.
  The browser can't turn an ordinary code into a framed one, or the other
  way round: nothing in the URL that opens the tool decides it. A framed
  code signs in on the tool host only; spent on the identity host it is
  refused.
- **The browser then holds a session cookie** that carries only an opaque
  random ID: `__Host-` prefixed, `HttpOnly`, `Secure`, `SameSite=Lax`. A
  framed code sets the same cookie with `SameSite=None; Partitioned`
  instead, because a `Lax` cookie isn't sent inside a cross-site frame:
  the browser sends that cookie only while the workspace's site is the
  top-level page, and keeps it apart from the tool host's own cookie.
  Only a framed code gets it. Every other sign-in, opening the tool in its
  own window and the kernel's sign-in among them, keeps `SameSite=Lax`.
  Safari doesn't send a partitioned cookie on a top-level navigation back
  from another site, which the kernel's sign-in needs. The
  session itself lives in Valkey, under a hash of the ID, and expires after
  1 hour idle or 12 hours at most. An open websocket ends too, not only
  after an hour of silence: every stream on the tool host ends at the
  session's absolute expiry. The session is checked when a stream opens, so
  on each request it allows, the gateway names the time the session has
  left in a request header, and Envoy ends the stream then. A client can't
  lengthen it: the gateway overwrites any value the client sent in that
  header, and no stream lasts more than 12 hours regardless. Requests to the
  identity host hold no stream open; each times out after 30 seconds. The
  session is bound to one session ID. Session IDs
  are never reused, and once a session's route is removed nothing reaches
  its host, so a session can't outlive its tool or open another one.
- **Every request is checked**, against the owner and session ID on the
  route, not only the first one.
- **Cross-site requests are refused.** Any request with an `Upgrade` header
  (a websocket), and any method other than `GET`, `HEAD` or `OPTIONS`, must
  carry an `Origin` equal to the tool host itself. A framed session's
  `SameSite=None` cookie travels on cross-site requests made under the
  workspace's site, so for it this check, not `SameSite`, is what stops
  another page there from sending a state-changing request or opening a
  websocket.
- **Only the workspace may frame a tool.** The gateway adds
  `Content-Security-Policy: frame-ancestors 'self' <workspace origin>` and
  `X-Frame-Options: SAMEORIGIN` to every response on the tool host, and
  `frame-ancestors 'none'` with `X-Frame-Options: DENY` on the identity
  host, including the redirects and refusals the gateway makes itself
  (the no-session page below sends a stricter policy of its own instead).
  The workspace origin is the one the gateway already allows for CORS, set
  at install, matched exactly, never a pattern. A browser that understands
  `frame-ancestors` ignores `X-Frame-Options` next to it, and one that
  doesn't gets the stricter `SAMEORIGIN`. Every sibling tool host serves
  another user's code, so it is attacker-controllable. Anyone can be
  signed in to another user's tool host by a link carrying that user's own
  valid code, and `SameSite=Lax` sends the cookie on a same-site iframe, so
  without these headers a sibling could frame a victim's tool and clickjack
  it. A sibling never matches the workspace origin. The gateway appends its
  policy to any the tool sends, and a browser enforces every policy, so the
  tool can't weaken it.
- **Why the workspace is trusted to frame a tool.** The workspace already
  holds the user's DPoP-bound token and asks for the sign-in codes, so
  framing gives it nothing it couldn't already do. What it adds is the
  workspace's own exposure: a page that frames the workspace could frame
  the tool through it and clickjack both. **The workspace must refuse
  being framed itself** (`frame-ancestors 'none'`), and the data plane
  relies on that. It can't check it. The partitioned cookie is keyed to
  the workspace's site, its registrable domain, not its exact origin, so
  pages elsewhere on that domain could make the browser send it on a
  plain `GET`. They can't read the answer, since a tool host has no CORS
  policy, and the Origin check above refuses anything that changes state.
  That domain is Allodium's own.
- **Every refusal looks the same**: one 403, whatever the cause, so probing a
  host reveals neither whose it is nor whether a code or session exists.
  One exception, which keeps the 403: a navigation inside a frame on a tool
  host (`Sec-Fetch-Dest: iframe`) gets a small page of the gateway's own
  instead of the plain refusal, the same page whatever the cause.
- **That page is a channel that carries no data.** Its one script posts
  `{kind: "no-session"}` to the parent window, addressed to the exact
  workspace origin, so the browser delivers it to no other page. The
  workspace learns only that the frame has no session here, and offers to
  open the tool in its own window. The message carries no session ID, no
  cause and nothing from the tool. The page has its own
  Content-Security-Policy: no source but that one script, pinned by its
  hash, and framing by the workspace only. That policy takes the place of
  the tool host's `frame-ancestors` on this one response, and is
  stricter, since it leaves out `'self'`. The page is never served on the
  identity host or for a request outside a frame, and the tool's own pages
  send the workspace nothing through it. Any further channel between the
  workspace and a tool's page, such as a theme switch, would be a channel
  into a page running user code, and needs the same exact-origin checks on
  both sides.
- **No user credential reaches the pod.** A tool host accepts no
  `Authorization` or DPoP credential and forwards none, and the gateway
  strips its session cookie before the request reaches the pod. The one
  path that takes a token, the identity host's kernel status below,
  forwards neither the token nor any cookie.
- **Codes, cookies and session IDs are never logged.**

#### What a tool pod holds, and what it can reach

Code in a user's notebook queries the warehouses as that user. It does that
with the user's **own** token, which only that pod can use. The data plane
never mints a token for a user, and no service principal's token enters a
tool pod.

- **A key born in the pod.** A tool with a kernel identity runs a second
  container in its pod, the identity container. It runs from the tool's
  image but under its own user. At start it generates the pod's P-256 DPoP
  key on a memory-backed volume that only it mounts, never on the user's
  volume. The key never leaves the pod.
- **Its owner's refresh token, bound to that key.** Opening the tool from
  the workspace also signs the kernel in. The identity container is served
  only at its own host, `k-<sid>.<tools domain>`, which carries no user content.
  - **Two cookies.** When the gateway redeems the workspace's sign-in code on
    the tool host, it sets that host's cookie and mints a second single-use
    code for the same session and owner. It redirects the browser to
    `k-<sid>/_allodium/kernel/login` with that code, and redeeming it there
    sets the identity host's own `__Host-` cookie. Every request to the
    identity host gets the same owner and Origin checks as the tool host,
    except the kernel status, which is checked by the owner's token.
    A framed code is never chained this way: the identity host and the
    sign-in service refuse framing, so the kernel signs in in a top-level
    window instead, with an ordinary code (see signing in from a popup,
    below).
  - **The code request.** The identity container redirects the browser to
    the tenant's sign-in realm: an authorization code request with PKCE and
    `dpop_jkt` set to its own key, as the workspace's public kernel client
    `dataplane-kernel-<workspace id>`, a client in that realm. The browser's
    sign-in session cookie stays on the sign-in service's origin.
  - **The callback.** The sign-in service redirects to the one callback host,
    `tools-callback.<tools domain>/<sid>`. While the session is live, the gateway
    bounces that to `k-<sid>/_allodium/kernel/callback`. On that path the
    gateway admits by cookie alone and never redeems a sign-in code, so the
    sign-in service's `code` parameter reaches the container.
  - **Why a separate origin.** Notebook output runs script on the tool host,
    and script can't read a cross-origin page's URL. So code in the tool
    can't intercept an authorization code: not the identity container's,
    and not one from a flow it started itself with its own key. The identity
    container's responses also refuse framing, send no referrer and isolate
    their opener. Its redirects back to the tool end in an empty fragment of
    their own, so a code a flow returned in the URL fragment
    (`response_mode=fragment`) isn't carried over to the tool's origin.
  - **The redemption.** The container redeems the code with its PKCE
    verifier and a proof from its key. It keeps the tokens only if their
    `sub` is the session owner's, so nobody can push their own code into
    someone else's pod. A copied code is useless without both the verifier
    and the key, and a copied refresh token is useless without the key.
  - **When sign-in fails.** If a sign-in chained from the tool host fails
    for any reason other than needing an interactive login, the browser
    still goes on to the tool, with the kernel signed out.
  - **Signing in from a popup.** When the workspace shows the tool in a
    frame, the kernel can't sign in inside it: the identity host and the
    sign-in service refuse to be framed, and keep refusing. So the
    workspace opens the identity host in a top-level window, with a sign-in code for the same
    session and owner, at `k-<sid>/_allodium/kernel/popup-login`. That runs
    the same code flow as above, but ends on a short page on the identity
    host that says whether the kernel is now signed in and closes itself
    where the browser allows. It never loads the tool, so the window opens
    no second tool session. The page carries no user content, no code and
    no token, and its own Content-Security-Policy admits only its one
    inline script and its one inline style, each pinned by hash. A failed
    sign-in from the popup ends on the same page, saying the kernel is not
    signed in.
  - **The kernel status.** The identity host isolates its opener, so the
    workspace can't watch that window or receive a message from it. It
    asks the data plane instead: `GET k-<sid>/_allodium/kernel/status`
    with the user's DPoP-bound token. The gateway verifies the token and
    its proof as it does for a warehouse, refusing any Origin but the
    workspace's, and admits the request only when the token's subject is the owner the
    session's route names. Every refusal is the same 403 as the rest of
    the host, a key set or replay store outage is a 503, and a subject
    over its proof quota is a 429. A 429, or a warming replay store's 503,
    names its wait in Retry-After, the one response header the route
    exposes to the workspace's origin. It never reads
    a cookie or a sign-in code on that path, and forwards no credential or
    cookie to the container. The answer is `{"signed_in": true}` or
    `{"signed_in": false}` and nothing else: no token, no expiry, no key,
    no notebook content. It is the one path on a session's hosts that a
    page on the workspace's origin may read cross-origin: its CORS policy
    admits that origin alone, and only on that path. The workspace's
    script reads it from the data plane directly, in the user's browser,
    so it tells the owner only what the owner just did, and nothing about
    it reaches the control plane.
- **The kernel never holds the key or the refresh token.** The identity
  container renews the access token itself, well before its 300-second
  expiry. Code in the tool container asks it, over the pod's loopback, for an
  `Authorization` header and a fresh DPoP proof for each request, and only
  for https URLs under `<domain>`. User code can therefore act as its owner,
  which is the point, but it can't copy out a credential that outlives the
  access token. The refresh tokens are rotating, DPoP-bound tokens issued by
  the data-plane issuer and stored in the issuer's Valkey (a single-replica
  TLS Valkey backed by a `ReadWriteOnce` PVC with `--appendonly yes` and
  `--appendfsync always`, so committed refresh families, single-use auth codes,
  break-glass link consumptions and DPoP proof keys survive restarts without
  reopening replay, while an empty or replaced volume still enters the
  fail-closed warming window). The issuer runs two replicas with a
  `PodDisruptionBudget` (`maxUnavailable: 1`), soft node spread and graceful
  drain; pod readiness checks signing, internal TLS and the loaded
  service-account snapshot independently of Valkey so `/jwks.json` and
  `/internal/machine-token` stay available across a Valkey restart while
  Valkey-backed endpoints answer 503 with `Retry-After`. Gateway
  service-account verification fails closed with no grace window: each Basic
  request verifies against the issuer before consulting the minted-token cache
  (retrying once on a fresh connection within ~2 seconds on a transport error,
  then returning 503 with `Retry-After: 1`), and any 401/403 evicts the cached
  token immediately. A kernel refresh
  family expires after 4 hours idle or 12 hours absolute, and reuse of a
  rotated refresh token revokes the entire family.
- **What it can reach.** A tool pod admits only the gateway, on the tool's
  port and the identity container's port, and the agent, on the identity
  container's activity port (see below). It may connect to only three
  places:
  - the ingress controller on 443, the same way a browser reaches the
    gateway, with TLS and the same token and proof checks, so a kernel's
    query is checked like a browser's, compute role included. A kernel's
    token carries at most `compute:user` (plus `workspace:viewer` if the
    owner holds it) and no administrative or other platform role, so code in
    the tool can run its owner's queries but never read other users' query
    history, manage compute, or obtain `catalog:admin`;
  - the data-plane issuer's internal HTTPS endpoint (`issuer-jwks`, port
    8443), over TLS verified against the issuer's private CA mounted
    read-only in the identity container alone (never in the tool container);
  - the cluster's DNS pods, which forward names they don't serve (see
    [What the egress lockdown does not stop](#what-the-egress-lockdown-does-not-stop)).

  It can't reach Polaris, the Trino coordinators, the gateway's Valkey, the
  agent, other tool pods, the customer IdP or the rest of the control
  plane, or the internet directly.
- **The issuer's internal token endpoint** listens on the issuer's internal
  HTTPS port (8443, alongside `/jwks.json`) and is never exposed by Ingress.
  NetworkPolicy admits only tool pods in the compute namespace (plus the
  in-cluster verifiers that fetch `/jwks.json`). It accepts only the
  workspace's kernel client (`dataplane-kernel-<workspace_id>`) on
  `authorization_code` and `refresh_token` grants, requires a DPoP proof
  whose `htu` matches the internal HTTPS token URL, refuses any scope
  escalation, and never issues workspace browser tokens.
- **The callback host is the one host without the cookie check.** The
  browser arrives there from the data-plane issuer on `login.<domain>`.
  Cookies are bound to their own host, so the browser has none to present
  there. That host only redirects: it reaches no upstream, and an unknown
  session ID matches no route. Its one difference from the "every refusal
  looks the same" rule above is that a live session's ID gets a redirect
  rather than a 404. Learning that requires already knowing the 128-bit
  random session ID, and the redirect leads only to the owner-checked
  identity host.
- **`X-Forwarded-Proto` stays trustworthy.** A tool pod reaches Envoy's
  router only through the ingress controller, which sets the header itself.

#### When a tool session stops on its own

The agent stops a tool session that has been idle for its idle timeout, which
the control plane sends with the session (15 to 480 minutes, 60 when unset),
and reports it `stopped` with the reason `idle`. The decision is made in the
data plane, from two readings that never leave it:

- **The gateway's last request.** The gateway's verifier keeps, in memory,
  the time of the last request it let through to each session's tool host
  or identity host. Websocket frames never reach it, only the request that
  opens the websocket, so traffic on an open websocket doesn't count as use. It
  serves those times on a port only the agent may reach, as session IDs and
  Unix times and nothing else: no user, no path, no request content.
- **Whether a cell is running.** The identity container asks the tool, over
  the pod's loopback, whether its kernel is running a cell, and serves only
  that bit and the last time it saw one running, on its activity port. Only
  the agent may connect to that port, and the Service doesn't expose it, so
  the gateway has no route to it. Asking the tool returns the open
  notebooks' file names too. The identity container drops them unread and
  never logs, keeps or serves them.

A session is idle once its timeout has passed since the latest of the two
readings, the session's start and the agent's own start. Both readings are
kept in memory, so a restarted agent watches for one timeout before it
stops anything, and a session whose pod predates the activity port is never
stopped this way. The agent then deletes the session's pod
and Service and keeps the user's volume. It never starts that session again:
the session ID is spent. The timestamps stay in the agent. Only the phase
and the fixed reason cross to the control plane.

The busy reading comes from a pod that runs the user's code, so the user can
fake it. Faking it keeps only that user's own session running, still metered
and still counted against the workspace's caps. The agent caps the size of
both answers, follows no redirect, and treats a time in the future as now.

#### Tool hosts are on another site from sign-in

**`<domain>` and `<tools domain>` must be domains dedicated to the data
plane.** Every host under one of them shares one site, so `SameSite` can't
separate a tool host from a sibling host, and a sibling host under someone
else's control could set cookies for the whole domain. The `__Host-` prefix
stops such a cookie from overwriting the session cookie, but nothing else
may be served under either domain. Even within the tools domain, the
sibling hosts are attacker-controllable: other users' tool hosts serve those
users' code. That is why the tool hosts refuse framing by any origin but
their own and the workspace's.

A tool host runs script from user content, and the data plane's sign-in is
served at `login.<domain>`. The tool hosts (`t-<sid>`, `k-<sid>` and
`tools-callback`) are served under `<tools domain>`, a separate registrable
domain, so that script is cross-site to sign-in: it can't set a cookie
sign-in receives or crowd sign-in's cookies out of their site's cookie
limit, and a browser that isolates processes by site keeps it out of
sign-in's process. Everything else, the warehouses,
the catalog, the query log and sign-in, stays under `<domain>`. The install
refuses a tools domain that is a subdomain or parent of `<domain>`. A
sibling under the same registrable domain is the same site too, and can't
be told apart without the Public Suffix List, so avoiding it is left to the
customer. `__Host-` cookies and the exact `Origin` checks hold whatever the
domain; the separate site is a layer on top of them.

A customer may opt out by serving the tool hosts under `<domain>` itself.
The tool hosts' own checks are unchanged, but notebook script is then
same-site with sign-in: it can break sign-in for that browser by filling
the shared cookie jar, it can share a browser process with sign-in, a cookie
under `<domain>` without the `__Host-` prefix has no second line of defence
against it, and it is same-site with anything served under `<domain>` later,
a management console included. The module's README sets this out as what
the customer accepts by taking the opt-out.

**Both domains are served over HTTPS on port 443 only.** Cookies aren't isolated
by port, and neither is `SameSite`. A page served from another port on a tool
host would carry that host's `__Host-` session cookie, and only the exact
Origin check keeps it from sending a state-changing request or opening a
websocket. So the gateway takes no port from the request: Envoy strips any
port from the Host, the Origin a tool host accepts is exactly
`https://<host>`, and the redirect after a sign-in goes to `https://<host>`.
An ingress on another port fails closed, never open. Both planes build
every data-plane URL on 443 too. The control plane builds the workspace's
tool sign-in URL, its CSP `connect-src` and the kernel client's registered
redirect URI pattern. The agent builds a tool's origin and its kernel's
redirect URI, and the kernel builds its DPoP `htu`. Serving the data plane
on another port would need a configured port carried through all of those,
in both planes, never one taken from a request.

## What you trust us with: who issues data-plane tokens

Every token the data plane accepts is issued by our sign-in service, not by
your identity provider. The structure above keeps your data out of the
control plane, but it does not stop the control plane from obtaining a token
the data plane accepts. This section says what follows from that.

### The chain as built

- **The realm signs the user in.** Our sign-in service keeps one realm per
  tenant. When you connect your IdP, the realm brokers the sign-in to it:
  your IdP vouches for the user to the realm, and the realm signs the user
  in. The realm also holds password sign-ins of its own: the first account
  admin it issues when your tenant is approved, every user until you require
  sign-in through your IdP, and, once you do, an operator break-glass, which
  turns password sign-in back on for an account admin for a limited time and
  is audited. No token from your IdP reaches the data plane.
- **The control plane exchanges the session for a data-plane token.** The
  workspace's browser generates a DPoP key it can't export. The control
  plane exchanges the user's realm session for an access token with this one
  workspace's data-plane audience, bound to that key. It does so as the
  realm's `dataplane-exchanger` client, authenticated with a private key the
  control plane holds.
- **A service account's token comes from the same realm**, minted by the
  gateway as the account's `svc-<name>` client with a key your data plane
  holds (see [Machine clients](#machine-clients)).
- **A notebook's kernel gets its own token from the same realm**, through
  the workspace's kernel client, bound to a key born in its pod (see
  [What a tool pod holds](#what-a-tool-pod-holds-and-what-it-can-reach)).
- **The data plane checks the realm's signature.** The gateway, Polaris, the
  warehouses, Spark Connect drivers and the query-log reader each check the
  token's issuer, audience and signature against the realm's key set, which
  they fetch live from `jwks_uri`. The realm's signing key lives in our
  sign-in service. `jwt_issuer`, `jwt_audience` and `jwks_uri` all come from
  the tfvars file the control plane issues, so changing any of them takes a
  `terraform apply` of yours.

### The realm writes the authorization claims

The data plane takes what a user may do from the token's claims, and the
realm writes them.

- **`groups`** is the user's realm group membership. The gateway's identity
  sync turns it into the user's Polaris principal roles, so it decides which
  catalog grants apply. Membership of your `catalog_admin_group`, deprecated
  and still honoured until a later release removes it, also makes the user
  catalog admin. You choose the group's name; the realm decides who is in
  it.
- **`allodium_roles`** naming `catalog:admin` makes the user catalog admin.
  You grant the role in the accounts app, the realm writes it into the
  token, and the gateway's identity sync assigns the user the `catalog:admin`
  principal role that holds the catalog's `catalog_admin`, and revokes it
  when a later workspace token (one naming `workspace:viewer`, as every
  signed-in user's does) lacks the role. A notebook kernel's token (its
  `azp` a `dataplane-kernel-` client) carries only what that client's scope
  lets through, `workspace:viewer` included when a compute role brings it,
  so it leaves the assignment as it is, and it never asks Polaris for the
  role either. It arrives in the verified
  token the data plane already receives; nothing about the catalog goes back
  to the control plane. Polaris's role filter passes no other
  `area:level` value of this claim.
- **`allodium_roles`** naming `compute:user`, `compute:manager` or
  `workspace:admin` lets the user reach a warehouse: the gateway refuses
  every request to a warehouse host from a token naming none of them,
  whether a browser or a machine client sends it. Naming `compute:monitor`,
  `compute:manager` or `workspace:admin` lets the user read every user's
  query history, in every workspace of the tenant. `compute:monitor` alone
  does not let the user reach a warehouse.
- **`allodium_roles`** naming `spark:user` or `workspace:admin` lets the
  user use a Spark cluster: the driver's auth-proxy refuses a verified
  token naming neither with `PermissionDenied`, before the request reaches
  Spark Connect. `compute:manager` does not include it, because a Spark
  cluster reads all of the tenant's data whatever the catalog grants. A
  notebook kernel's token carries no Spark role (at most `compute:user`),
  so code in a tool cannot use a Spark cluster as its owner.

### What a compromised control plane could do

If the control plane were compromised, or we acted against you, it could:

- **Obtain a token the data plane accepts** for any user of the tenant, with
  any groups and roles, catalog admin and `workspace:admin` included, for any
  of the tenant's workspaces. DPoP doesn't prevent it: the control plane
  binds such a token to a key of its own.
- **Turn password sign-in back on**, as the break-glass does, and sign in
  as a realm user without your IdP.
- **Change a user's realm groups or roles**, which needs no forged token at
  all. The user's next token carries the new groups and `allodium_roles`,
  and the gateway gives their principal the matching roles, catalog admin
  included.
- **Create a service account** with groups it chooses and a secret it
  knows, and use it like one of your machine clients; or register a key of
  its own on a `svc-*` client and get that client's tokens from the realm
  without the gateway. Neither reaches beyond the user tokens above.
- **Add a signing key to the realm.** The data plane trusts it with no
  notice. The gateway fetches the key set again when a token names a key it
  doesn't know, at most every 30 seconds, and every five minutes regardless,
  and it logs nothing when the set changes.

A catalog-admin token can grant any principal role access to any table in
the catalog, through the same grant writes the gateway forwards for the
workspace's admin pages, and change or remove the catalog's row filters
and column masks through the gateway's rules API, which records each change
in the store's history under the user the token names. It can read,
overwrite or drop those tables through the warehouses. What is at stake is the integrity of your data, not
only its confidentiality.

### What bounds it today

- **It has to come in like a browser**, through your ingress and the gateway.
  Nothing in the data plane accepts a connection from the control plane: the
  agent dials out to it, and the gateway is the only pod your ingress
  controller may reach. The gateway checks every request: its token and DPoP
  proof, or on a tool host the session a token opened. Polaris, the Trino
  coordinators and Postgres admit no traffic from outside the data plane. Spark Connect drivers admit connections only from
  pods in their own namespace, never from the ingress controller or another
  namespace, and tool pods can't connect to them. A notebook opened as a
  user is no way around this: code in a tool pod reaches the engines only
  through your ingress and the gateway.
- **It acts through the engines, as a user.** Storage credentials aren't
  handed out. The gateway strips both headers that ask Polaris to vend them
  (Iceberg's, with a table load, and Polaris's own for generic tables, which
  Polaris 1.9.1 ignores but a later release may not), and a test fails if
  any catalog route that forwards to Polaris keeps either. It refuses the
  catalog endpoints that hand out storage access or a principal's
  credentials, and never forwards to Polaris's token endpoint. With vended
  credentials, the default, the warehouses hold no
  object-store key. Polaris's bucket-wide key is held by Polaris, which uses
  it to issue scoped credentials and is reached only through the gateway's
  filtered catalog host and from inside the data plane, and in catalog-only
  mode by the warehouses, which use it to read files for each query. Where
  Spark is switched on, Spark holds a bucket-wide key of its own, and
  nothing outside its namespace reaches it. Where Spark has been switched
  off and its key retired, the gateway's verifier holds that key only to
  confirm the object store refuses it.
- **Detection is limited.** Its queries run as the user its token names, so
  your query log records them under that user's name and subject, where they look
  like the user's own. A catalog grant change through the gateway is not a
  query and never reaches the query log. It leaves the verifier's decision
  log line, which names the subject, the method and the catalog host but not
  the path, so not which grant changed; a line in the gateway's access log,
  with the time and status but no path; and the changed grant itself, in
  Polaris. Your ingress controller's access log, in your cluster, can record
  the source address and the path.

### What you can do today

- **Restrict which source addresses reach your ingress**, at your load
  balancer, firewall or ingress controller. The module has no setting for
  this; it is your infrastructure's. It works only if your users come from
  networks you know. If you restrict at the ingress controller itself, admit
  the addresses your tool pods connect from too: notebooks reach the gateway
  through the controller from inside the cluster.
- **Keep the gateway's and the ingress controller's logs in your own
  store.** Both write to their pods' output in your cluster. Shipped to a
  store you keep, they let you trace a token's use to a source address and a
  time after the pods are gone.
- **Watch the realm's key set.** `jwks_uri` is a public URL. Poll it from
  your own monitoring and alert when a key appears that you haven't seen.
  Our own key rotations add keys too, so an alert is a reason to ask, not
  proof of a compromise.

### An open question

Whether the data plane should trust your IdP directly instead, or a key the
data plane holds, is an open design question. It is not a plan, and nothing
here promises that it will change.

## What the egress lockdown does not stop

This is about data leaving your cluster, not about what reaches us: the
agent's connection to the control plane carries none of it. In the compute
namespace, where the agent and everything your users start run, the data
plane denies all egress by default and allows each component only the
destinations it needs. Two paths stay open to code your users run in
notebooks and on Spark:

- **DNS.** Every pod there may send lookups, to your cluster's DNS pods only
  (`cluster_dns` in the Terraform module). Your cluster's resolver forwards
  every name it doesn't serve upstream, so that code can carry data out
  encoded in the names it looks up, under a domain whose name servers
  someone else runs. NetworkPolicy can't filter names. Closing it takes a
  DNS-aware policy in your CNI or a resolver that doesn't forward; see
  "Cluster DNS" in the
  [module README](../terraform/modules/data-plane/README.md#cluster-dns).
- **The object store's addresses.** While Spark is on, Spark drivers and
  executors may reach `object_store_cidrs` on the object store's ports. Where those addresses
  serve other buckets too, as a public S3 endpoint does, code holding any
  key, its own included, can write to a bucket that isn't yours. Closing it
  is the object store's control, such as a VPC endpoint policy or a
  restriction on which buckets or networks it serves, not a NetworkPolicy.

## Honest framing (we will not overstate this)

"The vendor sees only compute usage" would be **too strong**, and we won't say
it. Because identity and management are vendor-hosted, the control plane *does*
hold **user identities and management actions** — that is **PII**, which makes
the vendor a data **processor** (a DPA, subprocessor list, retention/deletion,
and data residency all apply).

The correct, complete statement is:

> **No query data, query results, query text or history, table/catalog
> metadata, catalog grants or storage credentials, in our storage, logs or
> transit, beyond the names a bookmark from an older workspace carries in its
> path — but yes, user identities and management actions, as any managed
> control plane must.**

Authorization to your data is rooted in our sign-in service; see
[What you trust us with](#what-you-trust-us-with-who-issues-data-plane-tokens).

## Why you can believe it: it is open source and testable

- **This data plane is the code you run.** The agent, the charts, and the
  Terraform module are in this repository for you to audit and to fork.
- **The invariant is expressed as tests.** The security-critical properties —
  the agent input constraint, the boundary invariant, and tenant isolation — are
  **pure domain unit tests** that run without Kubernetes, Postgres, or a network,
  because the agent's domain has no IO. See the agent's `internal/` tests
  (e.g. the "no k8s call in domain" and tenant-isolation tests). The properties
  the product's trust depends on are cheap to test exhaustively.
- **The wire contract is public and additive-only.** Everything the agent may
  send or receive is defined in the public `allodium-co/contract` repo. A field
  cannot secretly widen the boundary — new fields are reviewed against exactly
  this document.

## Deployment topology does not change the boundary

The control plane deploys per **region** (metadata/PII residency follows the
region) and in either a **shared multi-tenant** or a **dedicated single-tenant**
(sovereignty) shape. **The data plane is identical and this boundary invariant
is identical across all of them** — only the control plane's region and tenancy
change.

---

*This document is the load-bearing summary of the data plane's guarantees; where it
and the code disagree, the code — and a bug report — win.*
