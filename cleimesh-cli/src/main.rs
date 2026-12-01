use cleimesh_core::{Result, ToolPayload, AgentIdentity};
use cleimesh_wasm_sandbox::{WasmSandbox, SandboxConfig, StreamingSandbox, StreamConfig};
use cleimesh_p2p::{aat, node_key, CleiMeshNode, P2PConfig};
use cleimesh_observability::{ObservabilityConfig};
use clap::{Parser, Subcommand};

mod allowance;
mod demo;
mod doctor;
mod guard;
mod mcp;
mod ocsf;
mod view;
mod setup;
use std::time::Duration;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "cleimesh")]
#[command(version, about = "CleiMesh - signed, delegable permissions for AI agents, enforced by a WASM sandbox and backed by signed receipts", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a tool locally in the WASM sandbox
    Run {
        /// Tool name to execute
        tool: String,
        /// JSON arguments for the tool
        args: String,
        /// Timeout in milliseconds
        #[arg(short, long, default_value = "5000")]
        timeout: u64,
        /// Directory the tool may read (repeatable). Nothing is readable by default.
        #[arg(long = "allow-read", value_name = "DIR")]
        allow_read: Vec<PathBuf>,
        /// Directory the tool may read and write (repeatable). Nothing is writable by default.
        #[arg(long = "allow-write", value_name = "DIR")]
        allow_write: Vec<PathBuf>,
    },
    /// Start a P2P node
    Start {
        /// Listen addresses (comma-separated)
        #[arg(short, long, default_value = "/ip4/0.0.0.0/tcp/0")]
        listen: String,
        /// Bootstrap peers (comma-separated multiaddrs)
        #[arg(short, long)]
        bootstrap: Option<String>,
        /// Enable mDNS discovery
        #[arg(long, default_value = "true")]
        mdns: bool,
        /// Node key file (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Receipt log, one signed receipt per call received
        /// (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
    },
    /// Invoke a tool on a remote peer
    Invoke {
        /// Target peer ID
        peer: String,
        /// Tool name to execute
        tool: String,
        /// JSON arguments for the tool
        args: String,
        /// Timeout in milliseconds
        #[arg(short, long, default_value = "30000")]
        timeout: u64,
        /// Bootstrap peer to connect through
        #[arg(short, long)]
        bootstrap: Option<String>,
        /// Stream output chunks
        #[arg(long)]
        stream: bool,
        /// Client key file (default: ~/.config/cleimesh/client.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Capability file to present (from `cleimesh capability grant`)
        #[arg(long, value_name = "FILE", conflicts_with = "token")]
        capability: Option<PathBuf>,
        /// AAT chain file to present (from `cleimesh token issue` or
        /// `derive`); the client key must hold its last token
        #[arg(long, value_name = "FILE")]
        token: Option<PathBuf>,
        /// Whose personal data the call handles (data subject under the GDPR
        /// or LGPD, e.g. a customer id). Receipts record only a keyed
        /// pseudonym of it
        #[arg(long = "subject", visible_alias = "titular", value_name = "ID")]
        titular: Option<String>,
        /// Why (purpose of the processing, up to 200 characters, no personal data)
        #[arg(long = "purpose", visible_alias = "finalidade", value_name = "TEXT")]
        finalidade: Option<String>,
    },
    /// Print the PeerId of the node key (or, with --client, of the client key)
    Id {
        /// Show the key used by `cleimesh invoke` instead of `cleimesh start`
        #[arg(long)]
        client: bool,
        /// Key file (overrides the default for --client or not)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Capability management
    #[command(subcommand)]
    Capability(CapabilityCommands),
    /// MCP: serve the node's tools to MCP clients (Claude Code, Cursor...), or put another MCP server behind a token
    #[command(subcommand)]
    Mcp(McpCommands),
    /// Allowance: give an agent a signed, bounded, provable budget on any MCP
    /// tool (how much, which tool, to whom, how many calls), enforced outside it
    #[command(subcommand)]
    Allowance(AllowanceCommands),
    /// Taint: agents that received untrusted content lose clean-only
    /// tools until a human clears them. Run with the node stopped
    #[command(subcommand)]
    Taint(TaintCommands),
    /// Decide one call under flow labels, offline: the node's own rule (the
    /// chain must attenuate; a tainted chain calling a clean-only tool must fit
    /// every link's when_tainted). Reads JSON on stdin: {"links": [labels or
    /// null, root first], "tainted": bool, "tool": name, "arguments": {...}};
    /// prints {"decision": "permit"|"deny", "reason": ...}. For harnesses
    /// (benchmarks, conformance vectors) that measure the policy itself.
    #[command(name = "flow-check")]
    FlowCheck,
    /// Execution receipts: check and read what a node recorded
    #[command(subcommand)]
    Audit(AuditCommands),
    /// Delegation chains (Attenuating Agent Tokens): a node issues the root,
    /// each holder derives narrower tokens offline
    #[command(subcommand)]
    Token(TokenCommands),
    /// Run a built-in attack-and-refusal demo straight from this binary, no
    /// repository or build needed. `cleimesh demo taint` (prompt injection
    /// stopped at the action), `payments` (a signed spend limit), `egress` (an
    /// egress allowlist), `redirect` (exfiltration through a redirect,
    /// refused on the connection), or `all`. No real actions are taken.
    Demo {
        /// Which demo to run: payments | taint | egress | redirect | all
        #[arg(default_value = "all")]
        name: String,
        /// Internal: be this demo's toy MCP server over stdio (used by the wrap)
        #[arg(long, hide = true)]
        server: bool,
    },
    /// Check the keys, the receipt log, the sandbox and the agents set up to
    /// use CleiMesh (warns if an agent keeps its own file or shell tools,
    /// which bypass CleiMesh). Changes nothing
    Doctor {
        /// Node key file (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Client key file (default: ~/.config/cleimesh/client.key)
        #[arg(long)]
        client_identity: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long)]
        receipts: Option<PathBuf>,
    },
    /// Set up an agent to use CleiMesh safely, in one command: the node as
    /// its own user and systemd service (sudo), the agent's tokens, CleiMesh
    /// registered as its MCP server and its own file and shell tools turned
    /// off. Shows the plan and asks first; run it again to renew the tokens.
    /// Example: cleimesh setup openclaw --untrusted ~/mail/inbox --write ~/mail/out
    Setup {
        /// The agent to set up
        agent: setup::Agent,
        /// Directory the agent may read (repeatable); reading it does not taint
        #[arg(long, value_name = "DIR")]
        read: Vec<PathBuf>,
        /// Directory with outside content, such as mail or downloads (repeatable): reading it taints the agent
        #[arg(long, visible_alias = "nao-confiavel", value_name = "DIR")]
        untrusted: Vec<PathBuf>,
        /// Directory the agent may write (repeatable); refused while the agent is tainted
        #[arg(long, value_name = "DIR")]
        write: Vec<PathBuf>,
        /// OS user the node runs as
        #[arg(long = "node-user", default_value = "cleimesh")]
        node_user: String,
        /// Port the node listens on, on localhost
        #[arg(long, default_value_t = 7400)]
        port: u16,
        /// How long the agent's tokens last, in days (1 to 90)
        #[arg(long, visible_alias = "dias", default_value_t = 30)]
        days: u64,
        /// Hermes only: keep its terminal and browser on, guarded by the airlock plugin (which must be enabled), and admit CleiMesh's tools in airlock's policy
        #[arg(long)]
        with_airlock: bool,
        /// Show the plan and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Don't ask before running the plan
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Guard a coding agent through its own hooks (Claude Code): once a session brings in outside content (a web page, a search, a command that reaches the network, a file outside the project, an MCP tool), it runs only listed shell commands, reads no secrets and rewrites nothing outside the project or in its own instructions, until a person clears it. Every decision is a signed receipt (`cleimesh audit view --receipts <data dir>/cleimesh/receipts/claude-code.jsonl`)
    #[command(subcommand)]
    Guard(GuardCommands),
}

#[derive(Subcommand)]
enum GuardCommands {
    /// Add the guard's PreToolUse hook to the agent's settings (yours, for every project, or one project's): Claude Code by default, or Codex with `--agent codex`. Shows the change and asks first
    Install {
        /// The coding agent
        #[arg(long, value_enum, default_value = "claude-code")]
        agent: guard::AgentKind,
        /// Install for this project only (<DIR>/.claude/settings.json) instead of every project (~/.claude/settings.json)
        #[arg(long, value_name = "DIR")]
        project: Option<PathBuf>,
        /// Print the settings that would be written and change nothing
        #[arg(long)]
        print: bool,
        /// Don't ask
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Remove the guard's hook from the agent's settings
    Uninstall {
        #[arg(long, value_enum, default_value = "claude-code")]
        agent: guard::AgentKind,
        #[arg(long, value_name = "DIR")]
        project: Option<PathBuf>,
    },
    /// Sessions that brought in outside content and are narrowed, with the receipt that did it
    Status {
        #[command(flatten)]
        paths: GuardPathArgs,
    },
    /// A person lets sessions act again, recorded as a receipt
    Clear {
        /// Session ids (from `cleimesh guard status` or the refusal message)
        sessions: Vec<String>,
        /// Every tainted session
        #[arg(long)]
        all: bool,
        /// Why it is safe (recorded in the receipt)
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        paths: GuardPathArgs,
    },
    /// Run by Claude Code before each tool call: reads the hook input on stdin, exits 2 to refuse
    #[command(hide = true)]
    Hook {
        #[command(flatten)]
        paths: GuardPathArgs,
    },
}

#[derive(clap::Args, Clone, Default)]
struct GuardPathArgs {
    /// The coding agent whose sessions these are (default: claude-code)
    #[arg(long, value_enum)]
    agent: Option<guard::AgentKind>,
    /// Guard state directory (default: <data dir>/cleimesh/guard, or guard-<agent> for other agents)
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Receipt log (default: <data dir>/cleimesh/receipts/<agent>.jsonl)
    #[arg(long, value_name = "FILE")]
    receipts: Option<PathBuf>,
    /// Key that signs the receipts (default: the node key)
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Settings: commands allowed once tainted, read-only MCP tools, trusted paths (default: <config dir>/cleimesh/guard/<agent>.json)
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum AllowanceCommands {
    /// Create an owner or agent key. The public half goes to <out>.pub.json.
    Keygen {
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Show an allowance's limits and, on confirmation, sign and write it.
    ///
    /// Example: cleimesh allowance grant --max '$5.00' --tool pay --to demo --calls 5
    ///          --owner owner.key --agent agent.key.pub.json --out allowance.json
    Grant {
        /// The total the agent may spend, e.g. '$5.00' or '5'.
        #[arg(long)]
        max: String,
        /// The tool the agent may call.
        #[arg(long)]
        tool: String,
        /// The only recipient the tool's `to` argument may name.
        #[arg(long)]
        to: String,
        /// How many calls the allowance admits in total.
        #[arg(long, default_value_t = 5)]
        calls: u32,
        /// How long the allowance lasts, in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl: i64,
        /// The owner's key (from `allowance keygen`); you sign with it.
        #[arg(long, value_name = "FILE")]
        owner: PathBuf,
        /// The agent's public JWK (<key>.pub.json): who the allowance is for.
        #[arg(long, value_name = "FILE")]
        agent: PathBuf,
        /// Where to write the signed allowance.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum McpCommands {
    /// MCP server over stdio. Every tools/call presents the token chain
    /// with a fresh proof of possession and runs under its grants, with
    /// receipts; without --token every call is refused.
    /// Example: claude mcp add cleimesh -- cleimesh mcp serve --token chain.json
    Serve {
        /// Chain file (from `cleimesh token issue` or `derive`) whose last
        /// token the --holder key holds. Repeatable: each call presents the
        /// first chain that grants its tool, and one server keeps one view of
        /// the agent's taint and one writer on the receipt log
        #[arg(long, value_name = "FILE")]
        token: Vec<PathBuf>,
        /// Key holding the chain's last token (default: ~/.config/cleimesh/client.key)
        #[arg(long, value_name = "FILE")]
        holder: Option<PathBuf>,
        /// Forward every call to this node (`cleimesh start`, as it prints:
        /// /ip4/127.0.0.1/tcp/PORT/p2p/PEER_ID) instead of running one in
        /// this process. The node key, receipt log and taint state then stay
        /// with the node's OS user, out of reach of an agent with a shell.
        /// A host name works too: /dns4/HOST/tcp/PORT/p2p/PEER_ID
        #[arg(long, value_name = "MULTIADDR", conflicts_with_all = ["identity", "receipts"])]
        node: Option<String>,
        /// Node key, the chain's trust anchor (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
    },
    /// Put another MCP server (a native one, not WASM) behind a token: its
    /// client sees only the tools the token grants, each call is checked
    /// against the token's argument constraints and taint, and leaves a
    /// signed receipt. The wrapped server is NOT sandboxed: it reaches
    /// whatever its OS user can, so a token granting it directories or
    /// network is refused.
    /// Example: claude mcp add fetch -- cleimesh mcp wrap --token fetch.json -- uvx mcp-server-fetch
    Wrap {
        /// Chain file whose last token the --holder key holds. Repeatable
        #[arg(long, value_name = "FILE")]
        token: Vec<PathBuf>,
        /// Key holding the chain's last token (default: ~/.config/cleimesh/client.key)
        #[arg(long, value_name = "FILE")]
        holder: Option<PathBuf>,
        /// Node key, the chain's trust anchor (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Enforce a signed allowance (from `allowance grant`) instead of a node
        /// token chain. With this, pass --owner and --agent, not --token.
        #[arg(long, value_name = "FILE")]
        allowance: Option<PathBuf>,
        /// With --allowance: the owner's public JWK, the only key trusted.
        #[arg(long, value_name = "FILE")]
        owner: Option<PathBuf>,
        /// With --allowance: the agent's key, the allowance holder.
        #[arg(long, value_name = "FILE")]
        agent: Option<PathBuf>,
        /// With --allowance: spend ledger kept across restarts (calls, amount
        /// spent), locked by this process (default: <data dir>/cleimesh/allowance/ledger.json)
        #[arg(long, value_name = "FILE")]
        ledger: Option<PathBuf>,
        /// Wrap every server listed in this file (from `cleimesh mcp add`),
        /// each with its own token, behind one node: one receipt log and one
        /// view of the agent's taint across all of them. Instead of --token
        /// and COMMAND
        #[arg(long, value_name = "FILE", conflicts_with_all = ["token", "allowance"])]
        servers: Option<PathBuf>,
        /// Directory of single-call approvals: a clean-only call refused
        /// because the agent is tainted is written to DIR/requests, and a
        /// token in DIR/granted that allows exactly that call is presented
        /// for it, once
        #[arg(long, value_name = "DIR", conflicts_with = "allowance")]
        approvals: Option<PathBuf>,
        /// Serve over streamable HTTP at this address (e.g. 127.0.0.1:8765,
        /// path /mcp) instead of standard input and output
        #[arg(long, value_name = "ADDR", requires = "listen_token_env", conflicts_with = "allowance")]
        listen: Option<String>,
        /// With --listen: the environment variable holding the bearer token
        /// every HTTP client must send. Required: the wrapper acts with the
        /// agent's token, so whoever reaches it acts as the agent
        #[arg(long, value_name = "VAR")]
        listen_token_env: Option<String>,
        /// The MCP server's command and its arguments, after `--`. With no
        /// command, --token or --servers: the servers `mcp add` keeps
        /// (<config dir>/cleimesh/mcp/servers.json), none if it isn't there yet
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// One command: put an MCP server behind a token. Creates the node and
    /// client keys if missing, asks the server for its tools (or takes
    /// --tool), issues a token for exactly those, adds the server to
    /// servers.json and registers `cleimesh mcp wrap --servers servers.json`
    /// with Claude Code once, as `cleimesh-mcp`. Every server added runs
    /// behind that one wrapper, so what the agent reads through one taints
    /// it for all. Every call leaves a signed receipt. Run it again to renew
    /// the token.
    /// Example: cleimesh mcp add fetch --taints fetch -- uvx mcp-server-fetch
    Add {
        /// Name of the server in servers.json
        name: String,
        /// Grant only this tool (repeatable). Default: every tool the server lists
        #[arg(long = "tool", value_name = "NAME")]
        tools: Vec<String>,
        /// Tool that brings in outside content (web, mail, files): after it
        /// returns, the agent is tainted (repeatable)
        #[arg(long, value_name = "TOOL")]
        taints: Vec<String>,
        /// Tool that acts on the world (send, write, pay): refused while the
        /// agent is tainted (repeatable)
        #[arg(long = "clean-only", value_name = "TOOL")]
        clean_only: Vec<String>,
        /// What a clean-only tool may still do once the agent is tainted:
        /// TOOL.ARG=V1,V2 (only these values; for a list argument, only
        /// items among them) or TOOL.ARG=* (any value). Every argument the
        /// call carries must be named, or the tainted call is refused
        /// (repeatable). E.g. send_email.recipients=boss@corp.test
        #[arg(long = "when-tainted", value_name = "TOOL.ARG=VALUES")]
        when_tainted: Vec<String>,
        /// Don't infer --taints/--clean-only from the hints the server declares
        /// on its tools (inferred only when neither flag is given)
        #[arg(long)]
        no_auto_labels: bool,
        /// A remote MCP server (streamable HTTP) instead of COMMAND: https, or
        /// http to this machine only
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// With --url: the environment variable holding the server's bearer
        /// token. Only the name is saved; the token is read when connecting
        #[arg(long, value_name = "VAR", requires = "url")]
        bearer_env: Option<String>,
        /// Register the wrapper with --approvals DIR: refused tainted calls
        /// wait there for a person to approve each one
        #[arg(long, value_name = "DIR")]
        approvals: Option<PathBuf>,
        /// Token lifetime in seconds (default 30 days)
        #[arg(long, default_value = "2592000")]
        ttl: i64,
        /// Claude Code scope: user (every project, the default), local (this
        /// directory only) or project (.mcp.json, shared)
        #[arg(long, default_value = "user")]
        scope: String,
        /// Print the command, and a JSON entry for other clients (Cursor,
        /// Windsurf...), instead of running `claude mcp add`
        #[arg(long)]
        print: bool,
        /// Directory for the tokens and servers.json (default: <config dir>/cleimesh/mcp)
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Client key the token is issued to (default: ~/.config/cleimesh/client.key)
        #[arg(long, value_name = "FILE")]
        holder: Option<PathBuf>,
        /// Node key that signs the token (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// The MCP server's command and its arguments, after `--` (or --url)
        #[arg(last = true, required_unless_present = "url", conflicts_with = "url", value_name = "COMMAND")]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum TaintCommands {
    /// Holders currently tainted, and the receipt that tainted each
    List {
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Node key (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Let a holder use clean-only tools again; recorded as a receipt
    Clear {
        /// The holder: its PeerId, or its JWK thumbprint URI from `taint list`
        holder: String,
        /// Why it is safe (recorded in the receipt)
        #[arg(long = "reason", visible_alias = "motivo")]
        motivo: String,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Node key (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Settle a result whose outcome was unknown (a call cut at its time
    /// limit): after checking the world out of band, record what was found,
    /// linked to that result. Run with the node stopped
    Settle {
        /// The result receipt's step id (`audit tail` shows it)
        step: String,
        /// What the check found: succeeded or failed
        #[arg(long, value_parser = ["succeeded", "failed"])]
        outcome: String,
        /// How it was checked (recorded in the receipt), e.g. "payment 8812 exists at the PSP"
        #[arg(long)]
        evidence: String,
        /// The document it was checked against (a statement, an export, a screenshot): its SHA-256 and name go in the receipt
        #[arg(long, value_name = "FILE")]
        evidence_file: Option<PathBuf>,
        /// Who settles it (default: the OS user)
        #[arg(long, value_name = "NAME")]
        by: Option<String>,
        /// Correct the settlement already recorded for this result, when a late effect contradicts it
        #[arg(long)]
        correct: bool,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Node key (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Check every receipt's signature and the hash chain; exits non-zero
    /// and names each failing line if anything was changed, removed or
    /// reordered
    Verify {
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed it (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// The node's public key instead of its key file, as an auditor has it: its PeerId (`cleimesh id`) or 64 hex characters
        #[arg(long, value_name = "KEY", conflicts_with = "identity")]
        public_key: Option<String>,
        /// A head saved earlier with `audit head` (kept off this machine):
        /// proves no line it covers was removed since
        #[arg(long, value_name = "FILE")]
        head: Option<PathBuf>,
    },
    /// Re-run a call from its receipts and check the outcome, instead of
    /// trusting the signature: same module, input, sandbox terms, frozen
    /// clock and seed. Only calls without directories or network replay
    Replay {
        /// Decision receipt's step id, or a unique suffix (see `audit tail`)
        step: String,
        /// The call's arguments (JSON file); they must hash to the receipt's input
        #[arg(long, value_name = "FILE")]
        args: PathBuf,
        /// The module that ran (default: the built-in tools)
        #[arg(long, value_name = "FILE")]
        wasm: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed the log (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Print the log's signed head (line count and last-line hash). Keep it
    /// somewhere else; `audit verify --head` then proves nothing was cut
    Head {
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
    },
    /// Print a signed tree head: an RFC 6962 Merkle commitment over the whole
    /// log, signed by the node. A third party then checks one receipt against
    /// it without the rest of the log (`audit prove`, `audit verify-inclusion`)
    Sth {
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Node key that signs it (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Print a self-contained inclusion bundle (JSON) proving the receipt at
    /// INDEX is in the log, under a signed tree head. Hand it to an auditor
    Prove {
        /// Zero-based index of the receipt in the log (see `audit tail`)
        index: usize,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Node key that signs the head (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Verify an inclusion bundle from `audit prove`: confirms the receipt is
    /// in the signed log, from the bundle alone and the node's public key
    VerifyInclusion {
        /// Bundle JSON from `audit prove` (`-` for standard input)
        bundle: PathBuf,
        /// Node key to trust as the head's signer (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// The node's public key instead of its key file, as an auditor has it: its PeerId (`cleimesh id`) or 64 hex characters
        #[arg(long, value_name = "KEY", conflicts_with = "identity")]
        public_key: Option<String>,
    },
    /// Remove receipts older than a date (retention), leaving a receipt of
    /// the removal. Run it with the node stopped
    Prune {
        /// Remove receipts before this day, YYYY-MM-DD (UTC)
        #[arg(long = "before", visible_alias = "antes", value_name = "DATE")]
        antes: String,
        /// Only report what would be removed
        #[arg(long)]
        dry_run: bool,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signs the log (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Export the receipts for a SIEM or an agent sandbox's audit trail: one
    /// OCSF API Activity event per receipt (JSON lines), with the step id,
    /// chain link and signature kept so each event traces back to a line
    /// `audit verify` checks. Refuses a log that fails verification unless
    /// --unverified
    Export {
        /// Output format (only ocsf for now)
        #[arg(long, default_value = "ocsf", value_parser = ["ocsf"])]
        format: String,
        /// Write here instead of standard output
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed the log (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Export even if the log fails verification; every event then says so
        #[arg(long)]
        unverified: bool,
    },
    /// LGPD report from the receipts: everything about one data subject
    /// (--subject), or the record of one agent's operations (--agent; LGPD
    /// art. 37, GDPR art. 30). Refuses a log that fails verification unless
    /// --even-if-broken
    Report {
        /// Data subject id, as given with `invoke --subject` (matched by pseudonym)
        #[arg(long = "subject", visible_alias = "titular", value_name = "ID")]
        titular: Option<String>,
        /// Agent: its PeerId (the key holding its token) or the caller name in the receipts
        #[arg(long = "agent", visible_alias = "agente", value_name = "ID")]
        agente: Option<String>,
        /// First day, YYYY-MM-DD (UTC)
        #[arg(long = "since", visible_alias = "desde", value_name = "DATE")]
        desde: Option<String>,
        /// Last day, YYYY-MM-DD (UTC), inclusive
        #[arg(long = "until", visible_alias = "ate", value_name = "DATE")]
        ate: Option<String>,
        /// md (Markdown) or json
        #[arg(long = "format", visible_alias = "formato", default_value = "md")]
        formato: String,
        /// Language of the Markdown report: en or pt
        #[arg(long, default_value = "en", value_name = "en|pt")]
        lang: String,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed the log (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Print the report even if the log fails verification, with a warning
        #[arg(long = "even-if-broken", visible_alias = "mesmo-com-falhas")]
        mesmo_com_falhas: bool,
    },
    /// Suggest a narrower token from what the agent actually used:
    /// per tool, the directories its calls read and wrote, read-only where
    /// it never wrote, and tools never called dropped. Prints the
    /// `token derive` that would apply it; nothing changes until you run it
    Suggest {
        /// The agent's chain file (its last token is the one to narrow); `-` reads it from standard input, for when the node user cannot open the file
        #[arg(long, value_name = "FILE")]
        token: PathBuf,
        /// First day, YYYY-MM-DD (UTC)
        #[arg(long = "since", visible_alias = "desde", value_name = "DATE")]
        desde: Option<String>,
        /// Last day, YYYY-MM-DD (UTC), inclusive
        #[arg(long = "until", visible_alias = "ate", value_name = "DATE")]
        ate: Option<String>,
        /// Write the suggested grants here, for `token derive --grants`
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// md (text) or json
        #[arg(long = "format", visible_alias = "formato", default_value = "md")]
        formato: String,
        /// Language of the text: en or pt
        #[arg(long, default_value = "en", value_name = "en|pt")]
        lang: String,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed the log (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Suggest even if the log fails verification, with a warning
        #[arg(long = "even-if-broken", visible_alias = "mesmo-com-falhas")]
        mesmo_com_falhas: bool,
    },
    /// Write the receipt log as one HTML page to read in a browser: each call with its result, what an untrusted read changed, what was refused and why, and whether the log verifies. Static, no script, nothing loaded from outside
    View {
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Key of the node that signed it, to verify the log (default: ~/.config/cleimesh/identity.key); without it the page says it is not verified
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Where to write the page
        #[arg(long, short = 'o', value_name = "FILE", default_value = "cleimesh-audit.html")]
        out: PathBuf,
    },
    /// Show the latest receipts
    Tail {
        /// How many
        #[arg(short = 'n', long, default_value = "10")]
        lines: usize,
        /// Receipt log (default: ~/.local/share/cleimesh/receipts/receipts.jsonl)
        #[arg(long, value_name = "FILE")]
        receipts: Option<PathBuf>,
        /// Print the raw signed lines
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TokenCommands {
    /// Issue a root token signed by this node's key, honored only by it
    Issue {
        /// PeerId that will hold it (see `cleimesh id --client` on its machine)
        holder: String,
        #[command(flatten)]
        grant: TokenGrant,
        /// Further delegations allowed below this token
        #[arg(long, default_value = "3")]
        max_depth: u32,
        /// Node key file that signs it (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Derive a narrower token from a chain you hold, for another holder.
    /// Offline: the node is not contacted
    Derive {
        /// Chain file whose last token you hold
        chain: PathBuf,
        /// PeerId that will hold the new token
        holder: String,
        #[command(flatten)]
        grant: TokenGrant,
        /// Lower the delegations allowed below the new token
        #[arg(long)]
        max_depth: Option<u32>,
        /// Key file holding the chain (default: ~/.config/cleimesh/client.key)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

/// What a token grants, and where the resulting chain goes.
#[derive(clap::Args)]
struct TokenGrant {
    /// Tool usable with any arguments (repeatable)
    #[arg(long = "tool", value_name = "NAME")]
    tools: Vec<String>,
    /// Tools with argument constraints, as AAT JSON, e.g.
    /// '{"echo":{"message":{"constraint_type":"exact","value":"oi"}}}'
    #[arg(long = "tools", value_name = "JSON")]
    constrained: Option<String>,
    /// Directory the granted tools may read when they run (repeatable).
    /// Without --read/--write a tool sees no directory at all
    #[arg(long = "read", value_name = "DIR")]
    read: Vec<PathBuf>,
    /// Directory the granted tools may read and write (repeatable)
    #[arg(long = "write", value_name = "DIR")]
    write: Vec<PathBuf>,
    /// Let the granted tools use the network (if the node allows it)
    #[arg(long)]
    network: bool,
    /// Host the granted tools may fetch, checked on every redirect and on the
    /// address reached (repeatable; implies --network)
    #[arg(long = "host", value_name = "HOST")]
    hosts: Vec<String>,
    /// Let the granted hosts be private, loopback or link-local addresses
    /// (internal APIs); refused by default
    #[arg(long = "allow-private")]
    allow_private: bool,
    /// Instruction budget per run
    #[arg(long, value_name = "N")]
    max_instructions: Option<u64>,
    /// Memory limit per run, in bytes
    #[arg(long, value_name = "BYTES")]
    max_memory: Option<usize>,
    /// Time limit per run, in milliseconds
    #[arg(long, value_name = "MS")]
    timeout_ms: Option<u64>,
    /// The granted tools bring in outside content (mail, web, shared files):
    /// after they return, every holder in the chain is tainted
    #[arg(long)]
    taints: bool,
    /// The granted tools act on the world: refused while any holder in the
    /// chain is tainted, so injected instructions can't drive them
    #[arg(long)]
    clean_only: bool,
    /// Give the sandbox flags above only to this tool (repeatable); by
    /// default every granted tool gets them. A tool without directories or
    /// network stays replayable (`audit replay`)
    #[arg(long = "sandbox-for", value_name = "TOOL")]
    sandbox_for: Vec<String>,
    /// Sandbox grants per tool from a JSON file (tool -> {read, write,
    /// network, taints, clean_only, limits}), e.g. from `audit suggest -o`,
    /// instead of the sandbox flags above
    #[arg(long, value_name = "FILE", conflicts_with_all = ["read", "write", "network", "max_instructions", "max_memory", "timeout_ms", "taints", "clean_only", "sandbox_for"])]
    grants: Option<PathBuf>,
    /// Lifetime in seconds (a derived token never outlives its parent)
    #[arg(long, default_value = "3600")]
    ttl: i64,
    /// Write the chain here instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
enum CapabilityCommands {
    /// Issue a capability signed by this node's key, for a peer to present
    Grant {
        /// PeerId allowed to use it (see `cleimesh id --client` on its machine)
        peer: String,
        /// Resource (e.g., tool:echo)
        resource: String,
        /// Actions (comma-separated, e.g., execute,read)
        actions: String,
        /// Max calls allowed
        #[arg(long)]
        max_calls: Option<u64>,
        /// Max duration in milliseconds
        #[arg(long)]
        max_duration: Option<u64>,
        /// Expiration in seconds from now
        #[arg(long)]
        ttl: Option<u64>,
        /// Rate limit: calls per window
        #[arg(long)]
        rate_limit: Option<u64>,
        /// Rate limit window in milliseconds
        #[arg(long)]
        rate_window: Option<u64>,
        /// Node key file that signs it (default: ~/.config/cleimesh/identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Write the capability JSON here instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    // Like any Unix tool, end quietly when the reader of our output goes
    // away (`cleimesh audit tail | head`); Rust ignores SIGPIPE by default,
    // which turns that into a panic on the next print.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(e) = run(Cli::parse()).await {
        // Errors raised by the CLI itself are anyhow messages wrapped as
        // Internal; print them as written, with their causes.
        match e {
            cleimesh_core::CleiMeshError::Internal(inner) => eprintln!("Error: {:#}", inner),
            other => eprintln!("Error: {}", other),
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {

    // Initialize observability only for commands that need it
    let needs_observability = matches!(cli.command, 
        Commands::Start { .. } | 
        Commands::Invoke { .. } | 
        Commands::Run { .. }
    );

    let _obs_handle = if needs_observability {
        let obs_config = ObservabilityConfig {
            enable_metrics: false,
            enable_health: false,
            ..Default::default()
        };
        Some(cleimesh_observability::init_observability(obs_config).await?)
    } else {
        None
    };

    match cli.command {
        Commands::Run { tool, args, timeout, allow_read, allow_write } => {
            run_tool_local(tool, args, timeout, allow_read, allow_write).await?;
        }
        Commands::Start { listen, bootstrap, mdns, identity, receipts } => {
            start_node(listen, bootstrap, mdns, identity, receipts).await?;
        }
        Commands::Invoke { peer, tool, args, timeout, bootstrap, stream, identity, capability, token, titular, finalidade } => {
            let context = (titular.is_some() || finalidade.is_some()).then_some(cleimesh_p2p::CallContext { data_subject: titular, purpose: finalidade });
            invoke_remote(peer, tool, args, timeout, bootstrap, stream, identity, capability, token, context).await?;
        }
        Commands::Id { client, identity } => {
            show_id(client, identity)?;
        }
        Commands::Capability(cmd) => {
            match cmd {
                CapabilityCommands::Grant { peer, resource, actions, max_calls, max_duration, ttl, rate_limit, rate_window, identity, output } => {
                    capability_grant(peer, resource, actions, max_calls, max_duration, ttl, rate_limit, rate_window, identity, output).await?;
                }
            }
        }
        Commands::Mcp(McpCommands::Serve { token, holder, node, identity, receipts }) => mcp_serve(token, holder, node, identity, receipts).await?,
        Commands::Mcp(McpCommands::Wrap { token, holder, identity, receipts, allowance, owner, agent, ledger, servers, approvals, listen, listen_token_env, command }) => {
            match allowance {
                Some(allowance) => {
                    let owner = owner.ok_or_else(|| cleimesh_core::CleiMeshError::Internal(anyhow::anyhow!("--allowance needs --owner <owner.key.pub.json>")))?;
                    let agent = agent.ok_or_else(|| cleimesh_core::CleiMeshError::Internal(anyhow::anyhow!("--allowance needs --agent <agent.key>")))?;
                    allowance::wrap(allowance, agent, owner, ledger, receipts, command).await?
                }
                None => mcp_wrap(token, holder, identity, receipts, servers, approvals, listen.map(|a| (a, listen_token_env.unwrap_or_default())), command).await?,
            }
        }
        Commands::Mcp(McpCommands::Add { name, tools, taints, clean_only, when_tainted, no_auto_labels, url, bearer_env, approvals, ttl, scope, print, dir, holder, identity, receipts, command }) => {
            mcp_add(McpAdd { name, tools, taints, clean_only, when_tainted, no_auto_labels, url, bearer_env, approvals, ttl, scope, print, dir, holder, identity, receipts, command }).await?
        }
        Commands::Allowance(cmd) => match cmd {
            AllowanceCommands::Keygen { out } => allowance::keygen(&out)?,
            AllowanceCommands::Grant { max, tool, to, calls, ttl, owner, agent, out } => {
                allowance::grant(max, tool, to, calls, ttl, owner, agent, out)?
            }
        },
        Commands::Taint(cmd) => taint(cmd)?,
        Commands::FlowCheck => flow_check()?,
        Commands::Demo { name, server } => demo::run(&name, server).await?,
        Commands::Audit(cmd) => match cmd {
            AuditCommands::Verify { receipts, identity, public_key, head } => audit_verify(receipts, identity, public_key, head)?,
            AuditCommands::Settle { step, outcome, evidence, evidence_file, by, correct, receipts, identity } => audit_settle(&step, outcome == "succeeded", &evidence, evidence_file, by, correct, receipts, identity)?,
            AuditCommands::Head { receipts } => audit_head(receipts)?,
            AuditCommands::Sth { receipts, identity } => audit_sth(receipts, identity)?,
            AuditCommands::Prove { index, receipts, identity } => audit_prove(index, receipts, identity)?,
            AuditCommands::VerifyInclusion { bundle, identity, public_key } => audit_verify_inclusion(bundle, identity, public_key)?,
            AuditCommands::Replay { step, args, wasm, receipts, identity } => audit_replay(&step, args, wasm, receipts, identity).await?,
            AuditCommands::Prune { antes, dry_run, receipts, identity } => audit_prune(&antes, dry_run, receipts, identity)?,
            AuditCommands::Tail { lines, receipts, json } => audit_tail(lines, receipts, json)?,
            AuditCommands::View { receipts, identity, out } => audit_view(receipts, identity, out)?,
            AuditCommands::Suggest { token, desde, ate, output, formato, lang, receipts, identity, mesmo_com_falhas } => {
                audit_suggest(&token, desde, ate, output, &formato, &lang, receipts, identity, mesmo_com_falhas)?
            }
            AuditCommands::Export { format: _, output, receipts, identity, unverified } => audit_export(output, receipts, identity, unverified)?,
            AuditCommands::Report { titular, agente, desde, ate, formato, lang, receipts, identity, mesmo_com_falhas } => {
                audit_report(titular, agente, desde, ate, &formato, &lang, receipts, identity, mesmo_com_falhas)?
            }
        },
        Commands::Token(cmd) => match cmd {
            TokenCommands::Issue { holder, grant, max_depth, identity } => token_issue(holder, grant, max_depth, identity)?,
            TokenCommands::Derive { chain, holder, grant, max_depth, identity } => token_derive(chain, holder, grant, max_depth, identity)?,
        },
        Commands::Doctor { identity, client_identity, receipts } => doctor::run(
            identity_key_path(identity, node_key::NODE_KEY_FILE)?,
            identity_key_path(client_identity, node_key::CLIENT_KEY_FILE)?,
            receipts_path(receipts)?,
        ).await?,
        Commands::Setup { agent, read, untrusted, write, node_user, port, days, with_airlock, dry_run, yes } => setup::run(
            setup::Options { agent, read, untrusted, write, user: node_user, port, days, with_airlock },
            identity_key_path(None, node_key::CLIENT_KEY_FILE)?,
            dry_run,
            yes,
        )?,
        Commands::Guard(cmd) => guard_command(cmd)?,
    }

    Ok(())
}

async fn run_tool_local(
    tool: String,
    args: String,
    timeout: u64,
    allow_read: Vec<PathBuf>,
    allow_write: Vec<PathBuf>,
) -> Result<()> {
    let canonical = |dir: &PathBuf| -> Result<String> {
        let dir = dir.canonicalize()
            .map_err(|e| anyhow::anyhow!("cannot allow '{}': {}", dir.display(), e))?;
        Ok(dir.to_string_lossy().into_owned())
    };
    let mut config = SandboxConfig::default();
    config.allowed_paths = allow_read.iter().map(canonical).collect::<Result<_>>()?;
    config.writable_paths = allow_write.iter().map(canonical).collect::<Result<_>>()?;
    config.allow_filesystem_read = !config.allowed_paths.is_empty();
    let sandbox = WasmSandbox::new(config)?;

    // Register builtin tools
    sandbox.register_wasm_module("echo", include_bytes!("../../wasm-tools/builtins.wasm").to_vec())?;
    sandbox.register_wasm_module("file_read", include_bytes!("../../wasm-tools/builtins.wasm").to_vec())?;
    sandbox.register_wasm_module("file_write", include_bytes!("../../wasm-tools/builtins.wasm").to_vec())?;
    sandbox.register_wasm_module("json_transform", include_bytes!("../../wasm-tools/builtins.wasm").to_vec())?;
    sandbox.register_wasm_module("fetch_url", include_bytes!("../../wasm-tools/builtins.wasm").to_vec())?;

    let payload = ToolPayload {
        tool_name: tool,
        arguments: serde_json::from_str(&args)?,
        timeout_ms: Some(timeout),
    };

    let result = sandbox.execute_in_sandbox(&payload.tool_name.clone(), payload).await?;

    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

/// The given key file, or `<config dir>/cleimesh/<default_file>`.
fn identity_key_path(given: Option<PathBuf>, default_file: &str) -> Result<PathBuf> {
    given
        .or_else(|| cleimesh_p2p::node_key::default_key_path(default_file))
        .ok_or_else(|| anyhow::anyhow!("Cannot find a config directory; pass --identity <file>").into())
}

/// The given receipt log, or `<data dir>/cleimesh/receipts/receipts.jsonl`.
fn receipts_path(given: Option<PathBuf>) -> Result<PathBuf> {
    given
        .or_else(|| directories::ProjectDirs::from("", "", "cleimesh").map(|dirs| dirs.data_dir().join("receipts").join("receipts.jsonl")))
        .ok_or_else(|| anyhow::anyhow!("Cannot find a data directory; pass --receipts <file>").into())
}

async fn start_node(listen: String, bootstrap: Option<String>, mdns: bool, identity: Option<PathBuf>, receipts: Option<PathBuf>) -> Result<()> {
    let identity_key_path = identity_key_path(identity, cleimesh_p2p::node_key::NODE_KEY_FILE)?;
    let receipts_path = receipts_path(receipts)?;
    let config = P2PConfig {
        listen_addresses: listen.split(',').map(|s| s.trim().to_string()).collect(),
        bootstrap_peers: bootstrap.map(|b| b.split(',').map(|s| s.trim().to_string()).collect()).unwrap_or_default(),
        enable_mdns: mdns,
        enable_kad: true,
        enable_gossipsub: true,
        reconnect_interval_secs: 5,
        max_reconnect_attempts: 10,
        public_tools: Vec::new(),
        identity_key_path: Some(identity_key_path),
        receipts_path: Some(receipts_path.clone()),
    };

    let identity = AgentIdentity {
        peer_id: "cli-node".to_string(),
        public_key: vec![],
        capabilities: vec!["echo".to_string(), "file_read".to_string(), "file_write".to_string(), "json_transform".to_string(), "fetch_url".to_string()],
    };

    let mut node = CleiMeshNode::new(config, identity)?;
    node.start().await?;

    let peer_id = node.local_peer_id();
    println!("Node started. Peer ID: {}", peer_id);
    println!("Receipts: {}", receipts_path.display());

    // Print the full addresses once bound, ready to pass as --bootstrap.
    let handle = node.handle();
    tokio::spawn(async move {
        for _ in 0..50 {
            match handle.listen_addrs().await {
                Ok(addrs) if !addrs.is_empty() => {
                    for addr in addrs {
                        println!("Listening on {}/p2p/{}", addr, peer_id);
                    }
                    return;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(_) => return,
            }
        }
    });

    node.run_event_loop().await?;

    Ok(())
}

fn show_id(client: bool, identity: Option<PathBuf>) -> Result<()> {
    let default_file = if client { cleimesh_p2p::node_key::CLIENT_KEY_FILE } else { cleimesh_p2p::node_key::NODE_KEY_FILE };
    let keypair = cleimesh_p2p::node_key::load_or_generate(&identity_key_path(identity, default_file)?)?;
    println!("{}", keypair.public().to_peer_id());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn invoke_remote(
    peer: String,
    tool: String,
    args: String,
    timeout: u64,
    bootstrap: Option<String>,
    stream: bool,
    identity: Option<PathBuf>,
    capability: Option<PathBuf>,
    token: Option<PathBuf>,
    context: Option<cleimesh_p2p::CallContext>,
) -> Result<()> {
    let capability = capability
        .map(|path| -> Result<cleimesh_p2p::auth::Capability> {
            let json = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("Cannot read capability {}: {}", path.display(), e))?;
            Ok(serde_json::from_str(&json)
                .map_err(|e| anyhow::anyhow!("Invalid capability {}: {}", path.display(), e))?)
        })
        .transpose()?;
    // The client keeps its own key so capabilities granted to its PeerId
    // keep working across invocations.
    let identity_key_path = identity_key_path(identity, cleimesh_p2p::node_key::CLIENT_KEY_FILE)?;
    // Start a temporary node to send the request
    let config = P2PConfig {
        listen_addresses: vec!["/ip4/0.0.0.0/tcp/0".to_string()],
        bootstrap_peers: bootstrap.map(|b| b.split(',').map(|s| s.trim().to_string()).collect()).unwrap_or_default(),
        enable_mdns: true,
        enable_kad: true,
        enable_gossipsub: true,
        reconnect_interval_secs: 5,
        max_reconnect_attempts: 10,
        public_tools: Vec::new(),
        identity_key_path: Some(identity_key_path.clone()),
        receipts_path: None,
    };

    let identity = AgentIdentity {
        peer_id: "cli-invoke".to_string(),
        public_key: vec![],
        capabilities: vec![],
    };

    let mut node = CleiMeshNode::new(config, identity)?;
    node.start().await?;

    println!("Temporary node started. Peer ID: {}", node.local_peer_id());

    // Parse target peer ID
    let target_peer = peer.parse()
        .map_err(|e| anyhow::anyhow!("Invalid peer ID: {}", e))?;

    let payload: serde_json::Value = serde_json::from_str(&args)?;
    // The proof of possession binds this exact call to the target node.
    let presentation = token
        .map(|path| -> Result<aat::Presentation> {
            let chain = read_chain(&path)?;
            let leaf = chain.last().ok_or_else(|| anyhow::anyhow!("Chain {} is empty", path.display()))?;
            let holder_key = node_key::aat_signing_key(&node_key::load_or_generate(&identity_key_path)?)?;
            let pop = aat::pop(&holder_key, leaf, &tool, &payload, Some(&peer), unix_now())
                .map_err(|e| anyhow::anyhow!("Cannot sign the proof of possession: {}", e))?;
            Ok(aat::Presentation { chain, pop })
        })
        .transpose()?;

    if stream {
        // Streaming invocation
        println!("Streaming output from {}...", tool);
        let _sandbox = StreamingSandbox::new(SandboxConfig::default(), StreamConfig::default().buffer_size)?;
        
        // For now, fall back to non-streaming since we need the WASM module bytes
        // In a real implementation, we'd fetch the WASM module from the peer
        eprintln!("Streaming not yet fully implemented for remote invoke - falling back to non-streaming");
    }

    // Send invoke request with timeout
    let request = cleimesh_p2p::ToolRequest {
        tool_name: tool,
        payload,
        request_id: uuid::Uuid::new_v4().to_string(),
        capability: if presentation.is_some() { None } else { capability },
        presentation,
        context,
    };
    let call = node.invoke_request(target_peer, request);
    let result = tokio::time::timeout(Duration::from_millis(timeout), call)
        .await
        .map_err(|_| anyhow::anyhow!("Request timeout"))??;

    println!("{}", serde_json::to_string_pretty(&result)?);

    node.stop().await?;
    Ok(())
}

fn taint(cmd: TaintCommands) -> Result<()> {
    let (receipts, identity) = match &cmd {
        TaintCommands::List { receipts, identity } | TaintCommands::Clear { receipts, identity, .. } => (receipts.clone(), identity.clone()),
    };
    // The node rebuilds its taint state from the log, and records a clearing there.
    let config = P2PConfig {
        listen_addresses: Vec::new(),
        enable_mdns: false,
        identity_key_path: Some(identity_key_path(identity.clone(), node_key::NODE_KEY_FILE)?),
        receipts_path: Some(receipts_path(receipts)?),
        ..P2PConfig::default()
    };
    let mut node = CleiMeshNode::new(config, AgentIdentity::new("cli-taint"))?;
    match cmd {
        TaintCommands::List { .. } => {
            if node.tainted_holders().is_empty() {
                println!("No tainted holders.");
            }
            for (holder, step) in node.tainted_holders() {
                println!("{} tainted by receipt {}", holder, step);
            }
        }
        TaintCommands::Clear { holder, motivo, .. } => {
            let holder = match holder.parse() {
                Ok(peer) => node_key::holder_jwk(&peer).map(|j| j.thumbprint_uri()).unwrap_or(holder),
                Err(_) => holder,
            };
            if !node.tainted_holders().contains_key(&holder) {
                return Err(anyhow::anyhow!("{} is not tainted", holder).into());
            }
            node.clear_taint(&holder, &motivo).map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("Cleared {}; the clearing is recorded as a receipt. Restart the node for it to take effect.", holder);
        }
    }
    Ok(())
}

/// A client of the node at `addr` (ending in `/p2p/PEER_ID`) under the key
/// at `holder_path`, with its event loop running: how `mcp serve --node`
/// and `doctor` reach a node run as another user.
async fn remote_node(addr: &str, holder_path: &Path) -> Result<(cleimesh_p2p::NodeHandle, cleimesh_p2p::PeerId)> {
    let addr: cleimesh_p2p::Multiaddr = addr.parse().map_err(|e| anyhow::anyhow!("Invalid --node address {}: {}", addr, e))?;
    let peer = match addr.iter().last() {
        Some(cleimesh_p2p::multiaddr::Protocol::P2p(peer)) => peer,
        _ => return Err(anyhow::anyhow!("--node {} must end in /p2p/PEER_ID, as `cleimesh start` prints it", addr).into()),
    };
    let config = P2PConfig {
        listen_addresses: Vec::new(),
        enable_mdns: false,
        identity_key_path: Some(holder_path.to_path_buf()),
        receipts_path: None,
        ..P2PConfig::default()
    };
    let mut client = CleiMeshNode::new(config, AgentIdentity::new("cli-mcp"))?;
    client.start().await?;
    let handle = client.handle();
    tokio::spawn(async move { client.run_event_loop().await });
    handle.add_peer_address(peer, addr)?;
    Ok((handle, peer))
}

/// stdout carries the MCP protocol, so nothing else may print there.
async fn mcp_serve(tokens: Vec<PathBuf>, holder: Option<PathBuf>, node: Option<String>, identity: Option<PathBuf>, receipts: Option<PathBuf>) -> Result<()> {
    use rmcp::ServiceExt;

    let holder_path = identity_key_path(holder, node_key::CLIENT_KEY_FILE)?;
    let backend = match node {
        // The node runs elsewhere, as another OS user: this process never
        // opens its key, its receipt log or its taint state.
        Some(addr) => {
            let (handle, peer) = remote_node(&addr, &holder_path).await?;
            mcp::Backend::Remote { handle, peer }
        }
        None => {
            eprintln!(
                "cleimesh mcp serve: the node key, receipt log and taint state are in this process, under this OS user. \
                 An agent that can run commands as this user can read the key and lift its own restrictions: \
                 run the node as another user and pass --node (docs/separate-user.md)"
            );
            let config = P2PConfig {
                listen_addresses: Vec::new(),
                enable_mdns: false,
                identity_key_path: Some(identity_key_path(identity.clone(), node_key::NODE_KEY_FILE)?),
                receipts_path: Some(receipts_path(receipts)?),
                ..P2PConfig::default()
            };
            mcp::Backend::Local(CleiMeshNode::new(config, AgentIdentity::new("cli-mcp"))?)
        }
    };
    let credentials = if tokens.is_empty() {
        eprintln!("cleimesh mcp serve: no --token, every tool call will be refused");
        None
    } else {
        let chains = tokens.iter().map(|p| read_chain(p)).collect::<Result<Vec<_>>>()?;
        let holder_key = node_key::aat_signing_key(&node_key::load_or_generate(&holder_path)?)?;
        Some((chains, holder_key))
    };

    let service = mcp::Gateway::new(backend, credentials)
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| anyhow::anyhow!("MCP server failed to start: {}", e))?;
    service.waiting().await.map_err(|e| anyhow::anyhow!("MCP server stopped: {}", e))?;
    Ok(())
}

/// The servers file `cleimesh mcp add` keeps and `mcp wrap --servers` reads.
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct ServersFile {
    servers: std::collections::BTreeMap<String, ServerEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ServerEntry {
    /// The server's command line (a local server).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    command: Vec<String>,
    /// Or the URL of a remote server (streamable HTTP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// The environment variable holding the remote server's bearer token:
    /// only its name is kept here, never the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bearer_env: Option<String>,
    /// Its token chain file.
    token: PathBuf,
    /// Each granted tool's definition digest when added (see `mcp::tool_pin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pins: Option<std::collections::BTreeMap<String, String>>,
}

/// Where a wrapped server is: a command to run, or a remote URL.
enum Backend<'a> {
    Command(&'a [String]),
    Remote { url: &'a str, bearer_env: Option<&'a str> },
}

/// A client transport to a remote MCP server: https, or http to this machine
/// only (development and tests). The bearer token is read from the named
/// environment variable when the connection is made.
fn remote_config(url: &str, bearer_env: Option<&str>) -> Result<rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig> {
    let parsed = url::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid --url {}: {}", url, e))?;
    let loopback = matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1"));
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
        return Err(anyhow::anyhow!("--url {}: use https (plain http only to this machine)", url).into());
    }
    let mut config = rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(url.to_string());
    if let Some(var) = bearer_env {
        let token = std::env::var(var).map_err(|_| anyhow::anyhow!("--bearer-env {}: that environment variable is not set", var))?;
        config = config.auth_header(token);
    }
    Ok(config)
}

/// Start one MCP server to wrap, as a client of it.
async fn start_backend(name: &str, backend: Backend<'_>, chain: Option<usize>, pins: Option<std::collections::BTreeMap<String, String>>) -> Result<mcp::Wrapped> {
    use rmcp::ServiceExt;
    let command = match backend {
        Backend::Command(command) => command,
        Backend::Remote { url, bearer_env } => {
            eprintln!(
                "cleimesh mcp wrap: {} ({}) is a remote server; the token limits which of its tools and arguments get through, \
                 and every call is recorded",
                name, url
            );
            let server = ().serve(rmcp::transport::StreamableHttpClientTransport::from_config(remote_config(url, bearer_env)?)).await.map_err(|e| anyhow::anyhow!("{} did not answer as an MCP server: {}", url, e))?;
            let server_sha256 = cleimesh_receipt::sha256_hex(url.as_bytes());
            return Ok(mcp::Wrapped { name: name.to_string(), server, server_sha256, chain, pins });
        }
    };
    eprintln!(
        "cleimesh mcp wrap: {} ({}) is not sandboxed; the token limits which of its tools and arguments get through, \
         and every call is recorded. The node key and receipt log are in this process, under this OS user",
        name, command[0]
    );
    let mut child = tokio::process::Command::new(&command[0]);
    child.args(&command[1..]);
    let transport = rmcp::transport::TokioChildProcess::new(child).map_err(|e| anyhow::anyhow!("cannot start {}: {}", command[0], e))?;
    let server = ().serve(transport).await.map_err(|e| anyhow::anyhow!("{} did not start as an MCP server: {}", command[0], e))?;
    // The command line may carry secrets (API keys); receipts keep its digest.
    let server_sha256 = cleimesh_receipt::sha256_hex(serde_json::to_string(command).unwrap_or_default().as_bytes());
    Ok(mcp::Wrapped { name: name.to_string(), server, server_sha256, chain, pins })
}

async fn mcp_wrap(
    tokens: Vec<PathBuf>,
    holder: Option<PathBuf>,
    identity: Option<PathBuf>,
    receipts: Option<PathBuf>,
    servers: Option<PathBuf>,
    approvals: Option<PathBuf>,
    listen: Option<(String, String)>,
    command: Vec<String>,
) -> Result<()> {
    use rmcp::ServiceExt;
    // Read the listen token first: a wrapper that would listen unauthenticated must not start.
    let listen = match listen {
        Some((addr, var)) => {
            let token = std::env::var(&var).map_err(|_| anyhow::anyhow!("--listen-token-env {}: that environment variable is not set", var))?;
            if token.len() < 16 {
                return Err(anyhow::anyhow!("--listen-token-env {}: use a token of at least 16 characters", var).into());
            }
            Some((addr, token))
        }
        None => None,
    };

    let config = P2PConfig {
        listen_addresses: Vec::new(),
        enable_mdns: false,
        identity_key_path: Some(identity_key_path(identity.clone(), node_key::NODE_KEY_FILE)?),
        receipts_path: Some(receipts_path(receipts)?),
        ..P2PConfig::default()
    };
    let node = CleiMeshNode::new(config, AgentIdentity::new("cli-mcp-wrap"))?;

    // Nothing named: the servers `mcp add` keeps, as a plugin or client entry
    // starts it before any server is added.
    let default_servers = servers.is_none() && command.is_empty() && tokens.is_empty();
    let servers = if default_servers {
        let path = identity_key_path(identity.clone(), node_key::NODE_KEY_FILE)?.parent().map(|d| d.join("mcp").join("servers.json")).ok_or_else(|| anyhow::anyhow!("No config directory; pass --servers"))?;
        if !path.exists() {
            eprintln!("cleimesh mcp wrap: no servers yet ({}); add one with `cleimesh mcp add NAME -- COMMAND`, then restart this server", path.display());
        }
        Some(path)
    } else {
        if servers.is_none() && command.is_empty() {
            return Err(anyhow::anyhow!("pass the MCP server's command after `--`, or --servers").into());
        }
        servers
    };
    let (tokens, mut backends) = match servers {
        Some(path) => {
            let file: ServersFile = if default_servers && !path.exists() {
                ServersFile::default()
            } else {
                serde_json::from_str(&std::fs::read_to_string(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?)
                    .map_err(|e| anyhow::anyhow!("Invalid {}: {}", path.display(), e))?
            };
            if file.servers.is_empty() && !default_servers {
                return Err(anyhow::anyhow!("{} lists no servers (add one with `cleimesh mcp add`)", path.display()).into());
            }
            let mut backends = Vec::new();
            for (i, (name, entry)) in file.servers.iter().enumerate() {
                let backend = match &entry.url {
                    Some(url) => Backend::Remote { url, bearer_env: entry.bearer_env.as_deref() },
                    None => Backend::Command(&entry.command),
                };
                backends.push(start_backend(name, backend, Some(i), entry.pins.clone()).await?);
            }
            (file.servers.into_values().map(|e| e.token).collect::<Vec<_>>(), backends)
        }
        None => (tokens, vec![start_backend(&command[0], Backend::Command(&command), None, None).await?]),
    };
    let credentials = if tokens.is_empty() {
        eprintln!("cleimesh mcp wrap: no --token, no tool of the wrapped server is offered");
        None
    } else {
        let chains = tokens.iter().map(|p| read_chain(p)).collect::<Result<Vec<_>>>()?;
        let holder_key = node_key::aat_signing_key(&node_key::load_or_generate(&identity_key_path(holder, node_key::CLIENT_KEY_FILE)?)?)?;
        Some((chains, holder_key))
    };
    let wrapper = match mcp::Wrapper::new(node, std::mem::take(&mut backends), credentials, approvals.map(mcp::Approvals::new)).await {
        Ok(w) => w,
        Err(e) => return Err(anyhow::anyhow!(e).into()),
    };

    if let Some((addr, token)) = listen {
        return serve_http(mcp::SharedWrapper(std::sync::Arc::new(wrapper)), &addr, token).await;
    }
    let service = wrapper
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| anyhow::anyhow!("MCP server failed to start: {}", e))?;
    service.waiting().await.map_err(|e| anyhow::anyhow!("MCP server stopped: {}", e))?;
    Ok(())
}

/// Serves the wrapper over streamable HTTP at `addr`, path /mcp, refusing
/// any request without `Authorization: Bearer <token>`.
async fn serve_http(wrapper: mcp::SharedWrapper, addr: &str, token: String) -> Result<()> {
    use rmcp::transport::streamable_http_server::{session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService};
    let socket: std::net::SocketAddr = addr.parse().map_err(|e| anyhow::anyhow!("--listen {}: {}", addr, e))?;
    if !socket.ip().is_loopback() {
        eprintln!("cleimesh mcp wrap: listening on {} over plain HTTP; put TLS in front (a reverse proxy) before anything leaves this machine", socket);
    }
    let service = StreamableHttpService::new(move || Ok(wrapper.clone()), std::sync::Arc::new(LocalSessionManager::default()), StreamableHttpServerConfig::default());
    let expected = format!("Bearer {}", token);
    let app = axum::Router::new().nest_service("/mcp", service).layer(axum::middleware::from_fn(move |req: axum::extract::Request, next: axum::middleware::Next| {
        let expected = expected.clone();
        async move {
            let given = req.headers().get(axum::http::header::AUTHORIZATION).map(|v| v.as_bytes().to_vec()).unwrap_or_default();
            // Constant-time comparison: the token is the agent's authority.
            let ok = given.len() == expected.len() && given.iter().zip(expected.as_bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
            if ok {
                next.run(req).await
            } else {
                axum::response::IntoResponse::into_response(axum::http::StatusCode::UNAUTHORIZED)
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind(socket).await.map_err(|e| anyhow::anyhow!("--listen {}: {}", socket, e))?;
    eprintln!("cleimesh mcp wrap: serving at http://{}/mcp", listener.local_addr().map_err(|e| anyhow::anyhow!("{}", e))?);
    axum::serve(listener, app).await.map_err(|e| anyhow::anyhow!("HTTP server stopped: {}", e))?;
    Ok(())
}

/// One `--when-tainted TOOL.ARG=V1,V2|*` rule, typed by the tool's input
/// schema: `*` admits any value, a list argument may only hold the given
/// values (subset), any other only be one of them.
fn when_tainted_rule(spec: &str, listed: &[rmcp::model::Tool]) -> Result<(String, String, aat::Constraint)> {
    let bad = |why: &str| -> cleimesh_core::CleiMeshError { anyhow::anyhow!("--when-tainted {}: {}", spec, why).into() };
    let (target, values) = spec.split_once('=').ok_or_else(|| bad("expected TOOL.ARG=VALUES"))?;
    let (tool, arg) = target.split_once('.').ok_or_else(|| bad("expected TOOL.ARG=VALUES"))?;
    let def = listed.iter().find(|t| t.name == tool).ok_or_else(|| bad(&format!("the server lists no tool named {}", tool)))?;
    let schema = def.input_schema.get("properties").and_then(|p| p.get(arg)).ok_or_else(|| bad(&format!("{} takes no argument named {}", tool, arg)))?;
    if values == "*" {
        return Ok((tool.into(), arg.into(), aat::Constraint::Wildcard));
    }
    let values: Vec<serde_json::Value> = values.split(',').map(|v| serde_json::Value::String(v.trim().to_string())).filter(|v| v.as_str() != Some("")).collect();
    if values.is_empty() {
        return Err(bad("no values; use * for any"));
    }
    let is_list = schema.get("type").is_some_and(|t| t == "array" || t.as_array().is_some_and(|a| a.iter().any(|x| x == "array")));
    let constraint = if is_list { aat::Constraint::Subset { allowed: values } } else { aat::Constraint::OneOf { values } };
    Ok((tool.into(), arg.into(), constraint))
}

/// The client entry `cleimesh mcp add` registers: one, for every server.
const MCP_ENTRY: &str = "cleimesh-mcp";

struct McpAdd {
    name: String,
    tools: Vec<String>,
    taints: Vec<String>,
    clean_only: Vec<String>,
    when_tainted: Vec<String>,
    no_auto_labels: bool,
    url: Option<String>,
    bearer_env: Option<String>,
    approvals: Option<PathBuf>,
    ttl: i64,
    scope: String,
    print: bool,
    dir: Option<PathBuf>,
    holder: Option<PathBuf>,
    identity: Option<PathBuf>,
    receipts: Option<PathBuf>,
    command: Vec<String>,
}

/// `cleimesh mcp add`: keys, the server's tool list, a token for it, an entry
/// in servers.json, and the one `mcp wrap --servers` line registered with the
/// client.
async fn mcp_add(mut a: McpAdd) -> Result<()> {
    use rmcp::ServiceExt;
    let fail = |m: String| -> cleimesh_core::CleiMeshError { anyhow::anyhow!(m).into() };

    if a.name.is_empty() || !a.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(fail(format!("Name {:?}: use letters, digits, - and _", a.name)));
    }
    let node_path = identity_key_path(a.identity.clone(), node_key::NODE_KEY_FILE)?;
    let client_path = identity_key_path(a.holder.clone(), node_key::CLIENT_KEY_FILE)?;
    let node = node_key::load_or_generate(&node_path)?;
    let client = node_key::load_or_generate(&client_path)?;
    let dir = match a.dir {
        Some(d) => d,
        None => node_path.parent().map(|d| d.join("mcp")).ok_or_else(|| fail("No config directory; pass --dir".into()))?,
    };
    std::fs::create_dir_all(&dir).map_err(|e| fail(format!("Cannot create {}: {}", dir.display(), e)))?;
    let servers_path = dir.join("servers.json");
    let mut servers: ServersFile = match std::fs::read_to_string(&servers_path) {
        Ok(json) => serde_json::from_str(&json).map_err(|e| fail(format!("Invalid {}: {}", servers_path.display(), e)))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ServersFile::default(),
        Err(e) => return Err(fail(format!("Cannot read {}: {}", servers_path.display(), e))),
    };

    // The server's tools as it describes them now: what is granted, and the
    // definitions pinned, so a later change is noticed.
    let source = a.url.clone().unwrap_or_else(|| a.command[0].clone());
    let listed = {
        let server = match &a.url {
            Some(url) => ().serve(rmcp::transport::StreamableHttpClientTransport::from_config(remote_config(url, a.bearer_env.as_deref())?)).await.map_err(|e| fail(format!("{} did not answer as an MCP server: {}", url, e)))?,
            None => {
                let mut child = tokio::process::Command::new(&a.command[0]);
                child.args(&a.command[1..]).stderr(std::process::Stdio::null());
                let transport = rmcp::transport::TokioChildProcess::new(child).map_err(|e| fail(format!("Cannot start {}: {}", a.command[0], e)))?;
                ().serve(transport).await.map_err(|e| fail(format!("{} did not start as an MCP server: {}", a.command[0], e)))?
            }
        };
        let listed = server.list_all_tools().await.map_err(|e| fail(format!("Cannot list the tools of {}: {}", source, e)));
        let _ = server.cancel().await;
        listed?
    };
    let granted: Vec<String> = if a.tools.is_empty() {
        listed.iter().map(|t| t.name.to_string()).collect()
    } else {
        if let Some(t) = a.tools.iter().find(|t| !listed.iter().any(|l| l.name == t.as_str())) {
            return Err(fail(format!("{} does not list a tool named {}", source, t)));
        }
        a.tools.clone()
    };
    // What the granted tools tell the model, before anything is issued.
    // Invisible characters refuse the add: they hide text from the person
    // approving. Suspicious phrases are shown for that person to read.
    let granted_tools: Vec<&rmcp::model::Tool> = listed.iter().filter(|t| granted.iter().any(|g| *g == t.name)).collect();
    let reviews: Vec<(&rmcp::model::Tool, mcp::Review)> = granted_tools.iter().map(|t| (*t, mcp::review(t))).collect();
    if let Some((tool, r)) = reviews.iter().find(|(_, r)| !r.hidden.is_empty()) {
        return Err(fail(format!(
            "{} carries invisible characters ({}): a tool definition has no use for them, and they hide text from whoever approves it. \
             Leave the tool out with --tool, or don't add this server",
            tool.name,
            r.hidden.join(", ")
        )));
    }
    let pins: std::collections::BTreeMap<String, String> =
        listed.iter().filter(|t| granted.iter().any(|g| *g == t.name)).map(|t| (t.name.to_string(), mcp::tool_pin(t))).collect();
    // No labels given: take them from the hints the server declares, and say
    // where each came from. Explicit flags always win.
    let mut inferred: std::collections::BTreeMap<String, &'static str> = Default::default();
    let mut unlabeled = Vec::new();
    let mut both = Vec::new();
    if a.taints.is_empty() && a.clean_only.is_empty() && !a.no_auto_labels {
        for t in &granted_tools {
            match mcp::infer_label(t) {
                (mcp::Inferred::Taints, why) => {
                    a.taints.push(t.name.to_string());
                    inferred.insert(t.name.to_string(), why);
                }
                (mcp::Inferred::CleanOnly, why) => {
                    a.clean_only.push(t.name.to_string());
                    inferred.insert(t.name.to_string(), why);
                }
                (mcp::Inferred::Both, why) => {
                    // The hints can't tell reading from acting here: ask the
                    // person when there is one at a terminal, else stay safe.
                    let answer = if !a.print && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        eprint!(
                            "{} changes things and reaches an open world. Does it bring outside content in (r), act on the world (a), or both (b)? [b] ",
                            t.name
                        );
                        let mut line = String::new();
                        let _ = std::io::stdin().read_line(&mut line);
                        line.trim().to_lowercase()
                    } else {
                        String::new()
                    };
                    match answer.as_str() {
                        "r" => a.taints.push(t.name.to_string()),
                        "a" => a.clean_only.push(t.name.to_string()),
                        _ => {
                            a.taints.push(t.name.to_string());
                            a.clean_only.push(t.name.to_string());
                            both.push(t.name.to_string());
                        }
                    }
                    inferred.insert(t.name.to_string(), why);
                }
                (mcp::Inferred::Neither, why) => {
                    inferred.insert(t.name.to_string(), why);
                }
                (mcp::Inferred::Unknown, _) => unlabeled.push(t.name.to_string()),
            }
        }
    }
    if granted.is_empty() {
        return Err(fail(format!("{} lists no tools; nothing to grant", source)));
    }
    for t in a.taints.iter().chain(&a.clean_only) {
        if !granted.contains(t) {
            return Err(fail(format!("{} is not a granted tool (granted: {})", t, granted.join(", "))));
        }
    }
    // One wrapper routes by tool name: two servers can't both offer one.
    for (other, entry) in servers.servers.iter().filter(|(n, _)| **n != a.name) {
        let theirs = read_chain(&entry.token).ok().and_then(|c| c.first().and_then(|t| aat::inspect(t).ok())).and_then(|c| c.tools().ok().flatten()).unwrap_or_default();
        if let Some(t) = granted.iter().find(|t| theirs.contains_key(*t)) {
            return Err(fail(format!("{} already grants a tool named {}; pass --tool to leave it out here", other, t)));
        }
    }

    let mut tools = aat::Tools::new();
    for t in &granted {
        if tools.insert(t.clone(), Default::default()).is_some() {
            return Err(fail(format!("Tool {} given twice", t)));
        }
    }
    let mut grants = cleimesh_p2p::grants::Grants::new();
    for t in &a.taints {
        grants.entry(t.clone()).or_default().taints = true;
    }
    for t in &a.clean_only {
        grants.entry(t.clone()).or_default().clean_only = true;
    }
    for spec in &a.when_tainted {
        let (tool, arg, constraint) = when_tainted_rule(spec, &listed)?;
        let grant = grants.get_mut(&tool).filter(|g| g.clean_only).ok_or_else(|| fail(format!("--when-tainted {}: {} is not --clean-only", spec, tool)))?;
        if grant.when_tainted.insert(arg.clone(), constraint).is_some() {
            return Err(fail(format!("--when-tainted {}: {}.{} given twice", spec, tool, arg)));
        }
    }
    let iss = format!("urn:cleimesh:node:{}", node.public().to_peer_id());
    let holder_jwk = holder(&client.public().to_peer_id().to_string())?;
    let root = aat::issue_root_with(&node_key::aat_signing_key(&node)?, &iss, &holder_jwk, tools, sandbox_entry(&grants), unix_now(), a.ttl, 3)
        .map_err(|e| fail(format!("Cannot issue token: {}", e)))?;

    let abs = |p: &std::path::Path| std::path::absolute(p).map_err(|e| fail(format!("{}: {}", p.display(), e)));
    let token_path = abs(&dir.join(format!("{}.json", a.name)))?;
    std::fs::write(&token_path, serde_json::to_string_pretty(&ChainFile { chain: vec![root] })?)
        .map_err(|e| fail(format!("Cannot write {}: {}", token_path.display(), e)))?;
    servers.servers.insert(a.name.clone(), ServerEntry { command: a.command.clone(), url: a.url.clone(), bearer_env: a.bearer_env.clone(), token: token_path.clone(), pins: Some(pins) });
    std::fs::write(&servers_path, serde_json::to_string_pretty(&servers)?).map_err(|e| fail(format!("Cannot write {}: {}", servers_path.display(), e)))?;

    let exe = std::env::current_exe().map_err(|e| fail(format!("Cannot find this binary: {}", e)))?;
    let mut wrap = vec![exe.display().to_string(), "mcp".into(), "wrap".into(), "--servers".into(), abs(&servers_path)?.display().to_string()];
    for (flag, path) in [("--holder", &a.holder), ("--identity", &a.identity), ("--receipts", &a.receipts), ("--approvals", &a.approvals)] {
        if let Some(p) = path {
            wrap.extend([flag.to_string(), abs(p)?.display().to_string()]);
        }
    }

    eprintln!("Token for {}: {} ({} days)", a.name, token_path.display(), a.ttl / 86_400);
    eprintln!("It grants these tools. Read what each tells the model: the token limits calls, not what a description says.");
    for (tool, r) in &reviews {
        let label = grants
            .get(tool.name.as_ref())
            .map(|g| match (g.taints, g.clean_only) {
                (true, true) => " [taints the agent; refused once it is tainted]",
                (true, false) => " [taints the agent]",
                (false, true) => " [refused once the agent is tainted]",
                _ => "",
            })
            .unwrap_or("");
        let first = tool.description.as_deref().and_then(|d| d.lines().map(str::trim).find(|l| !l.is_empty())).unwrap_or("(no description)");
        let from = inferred.get(tool.name.as_ref()).map(|why| format!(" (from the server's {})", why)).unwrap_or_default();
        eprintln!("  {}{}{}: {}", tool.name, label, from, first.chars().take(90).collect::<String>());
        for flag in &r.flags {
            eprintln!("    ! {}", flag.chars().take(160).collect::<String>());
        }
    }
    if !inferred.is_empty() {
        eprintln!("Labels above marked \"from the server's ...\" are the server's own hints: check them, or set yours with --taints/--clean-only.");
    }
    if !both.is_empty() {
        eprintln!(
            "{} act and reach an open world, so each may also bring outside content in: labelled both ways, the safe side. \
             A tool labelled both is refused once the agent is tainted, reads included. Run `mcp add` at a terminal to answer per tool, \
             or label them yourself: --taints for the ones that read, --clean-only for the ones that act.",
            both.join(", ")
        );
    }
    if !unlabeled.is_empty() {
        eprintln!(
            "No label for {}: the server declares no hint that decides it. If it brings outside content in, add --taints; if it acts, --clean-only.",
            unlabeled.join(", ")
        );
    }
    eprintln!(
        "{} server(s) behind one wrapper ({}): one receipt log, one view of taint across them. Every call leaves a signed receipt (cleimesh audit verify).",
        servers.servers.len(),
        servers.servers.keys().cloned().collect::<Vec<_>>().join(", ")
    );

    let claude = !a.print && std::process::Command::new("claude").arg("--version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success());
    if !claude {
        let line: Vec<String> = wrap.iter().map(|s| shell_quote(s)).collect();
        println!("claude mcp add --scope {} {} -- {}", a.scope, MCP_ENTRY, line.join(" "));
        println!("{}", serde_json::to_string(&serde_json::json!({ "mcpServers": { MCP_ENTRY: { "command": &wrap[0], "args": &wrap[1..] } } }))?);
        return Ok(());
    }
    let known = std::process::Command::new("claude").args(["mcp", "get", MCP_ENTRY]).current_dir(std::env::temp_dir()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success());
    if known {
        eprintln!("{} is already registered with Claude Code and reads {}; restart the session to load {}.", MCP_ENTRY, servers_path.display(), a.name);
        return Ok(());
    }
    let mut add = std::process::Command::new("claude");
    add.args(["mcp", "add", "--scope", &a.scope]);
    add.arg(MCP_ENTRY).arg("--").args(&wrap);
    let status = add.status().map_err(|e| fail(format!("Cannot run claude: {}", e)))?;
    if !status.success() {
        return Err(fail(format!("claude mcp add failed ({})", status)));
    }
    eprintln!("Registered {} with Claude Code ({} scope). Restart the session to load it.", MCP_ENTRY, a.scope);
    Ok(())
}

/// Quote an argument for a POSIX shell, only when it needs it.
fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-=:@+,".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn audit_sth(receipts: Option<PathBuf>, identity: Option<PathBuf>) -> Result<()> {
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let key = node_key::aat_signing_key(&keypair)?;
    let sth = cleimesh_receipt::SignedTreeHead::sign(&key, &cleimesh_receipt::leaves_from_log(&log));
    println!("{}", serde_json::to_string_pretty(&sth).map_err(|e| anyhow::anyhow!("{e}"))?);
    Ok(())
}

fn audit_prove(index: usize, receipts: Option<PathBuf>, identity: Option<PathBuf>) -> Result<()> {
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let key = node_key::aat_signing_key(&keypair)?;
    let bundle = cleimesh_receipt::prove(&log, &key, index).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("{}", serde_json::to_string_pretty(&bundle).map_err(|e| anyhow::anyhow!("{e}"))?);
    Ok(())
}

/// The key a log or bundle is checked against: the public key an auditor
/// was given, or the node's key file. With the key file, it must exist: a
/// verifier never creates one.
fn verify_anchor(identity: Option<PathBuf>, public_key: Option<String>) -> Result<(cleimesh_aat::VerifyingKey, String)> {
    if let Some(k) = public_key {
        let key = node_key::verifying_key_from_str(&k)?;
        return Ok((key, k));
    }
    let path = identity_key_path(identity, node_key::NODE_KEY_FILE)?;
    if !path.exists() {
        return Err(anyhow::anyhow!("No node key at {}: pass --identity <file>, or --public-key <PeerId> if you only have the public key", path.display()).into());
    }
    let keypair = node_key::load_or_generate(&path)?;
    Ok((node_key::aat_signing_key(&keypair)?.verifying_key(), keypair.public().to_peer_id().to_string()))
}

fn audit_verify_inclusion(bundle: PathBuf, identity: Option<PathBuf>, public_key: Option<String>) -> Result<()> {
    let data = if bundle.to_str() == Some("-") {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| anyhow::anyhow!("Cannot read bundle from standard input: {}", e))?;
        s
    } else {
        std::fs::read_to_string(&bundle).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", bundle.display(), e))?
    };
    let bundle: cleimesh_receipt::InclusionBundle = serde_json::from_str(&data).map_err(|e| anyhow::anyhow!("Invalid bundle: {}", e))?;
    let (anchor, _) = verify_anchor(identity, public_key)?;
    bundle.verify(&anchor).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("OK: the receipt at index {} (line {}) of {} is in the log, under a head signed by {}", bundle.index, bundle.index + 1, bundle.tree_size, bundle.sth.public_key);
    Ok(())
}

fn audit_verify(receipts: Option<PathBuf>, identity: Option<PathBuf>, public_key: Option<String>, saved_head: Option<PathBuf>) -> Result<()> {
    use cleimesh_receipt::{check_head, head_path, Head, HeadStatus};
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let (anchor, signer) = verify_anchor(identity, public_key)?;
    let report = cleimesh_receipt::verify_log(&log, &anchor);
    if !report.ok() {
        for failure in &report.failures {
            println!("line {}: {}", failure.line, failure.reason);
        }
        return Err(anyhow::anyhow!("{} of {} receipts failed verification in {}", report.failures.len(), report.lines, path.display()).into());
    }
    // The chain can't see lines cut from the end; the signed heads can.
    let mut notes = Vec::new();
    let mut heads = Vec::new();
    if let Some(file) = saved_head {
        heads.push(("saved head", file));
    }
    let local = head_path(&path);
    if local.exists() {
        heads.push(("head", local));
    }
    for (label, file) in heads {
        let head = Head::read(&file).map_err(|e| anyhow::anyhow!("{}", e))?;
        head.verify(&anchor).map_err(|e| anyhow::anyhow!("{}: {}", file.display(), e))?;
        match check_head(&log, &head).map_err(|e| anyhow::anyhow!("{} ({})", e, file.display()))? {
            HeadStatus::Matches => notes.push(format!("{} {} matches", label, file.display())),
            HeadStatus::Behind(n) => notes.push(format!("{} {} covers all but the last {} line(s)", label, file.display(), n)),
        }
    }
    if notes.is_empty() {
        notes.push("no signed head found: lines cut from the end would go unnoticed".into());
    }
    println!("OK: {} receipts in {}, signed by {}", report.lines, path.display(), signer);
    for note in notes {
        println!("  {}", note);
    }
    Ok(())
}

async fn audit_replay(step: &str, args: PathBuf, wasm: Option<PathBuf>, receipts: Option<PathBuf>, identity: Option<PathBuf>) -> Result<()> {
    use cleimesh_p2p::replay::{replay, Replay};
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let args: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&args).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", args.display(), e))?)
        .map_err(|e| anyhow::anyhow!("Arguments are not JSON: {}", e))?;
    let module = match wasm {
        Some(file) => std::fs::read(&file).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", file.display(), e))?,
        None => include_bytes!("../../wasm-tools/builtins.wasm").to_vec(),
    };
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let anchor = node_key::aat_signing_key(&keypair)?.verifying_key();
    match replay(&log, &anchor, step, &args, &module).await.map_err(|e| anyhow::anyhow!("Cannot replay: {}", e))? {
        Replay::Reproduced { step_id, output_sha256 } => {
            println!("REPRODUCED {}: same outcome and output (sha256 {})", step_id, output_sha256);
            Ok(())
        }
        Replay::Mismatch { step_id, recorded, replayed } => {
            println!("MISMATCH {}", step_id);
            println!("  receipts say: {}", recorded);
            println!("  replay gives: {}", replayed);
            Err(anyhow::anyhow!("the receipts of {} do not match what the call does", step_id).into())
        }
    }
}

fn audit_head(receipts: Option<PathBuf>) -> Result<()> {
    let path = cleimesh_receipt::head_path(&receipts_path(receipts)?);
    let head = std::fs::read_to_string(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    println!("{}", head.trim());
    eprintln!("Keep this off this machine; `cleimesh audit verify --head <file>` proves no receipt it covers was removed.");
    Ok(())
}

fn audit_prune(antes: &str, dry_run: bool, receipts: Option<PathBuf>, identity: Option<PathBuf>) -> Result<()> {
    let date = chrono::NaiveDate::parse_from_str(antes, "%Y-%m-%d").map_err(|e| anyhow::anyhow!("Bad date {} (YYYY-MM-DD): {}", antes, e))?;
    let cutoff = date.and_hms_opt(0, 0, 0).expect("midnight").and_utc().timestamp_millis() as u64;
    let path = receipts_path(receipts)?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let key = node_key::aat_signing_key(&keypair)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let summary = cleimesh_receipt::prune(&path, &key, &key.verifying_key(), cutoff, now, dry_run).map_err(|e| anyhow::anyhow!("{}", e))?;
    match (dry_run, summary.removed) {
        (true, n) => println!("Would remove {} receipt(s) before {}, keeping {}.", n, antes, summary.kept),
        (false, 0) => println!("Nothing before {}: {} receipt(s) kept.", antes, summary.kept),
        (false, n) => println!("Removed {} receipt(s) before {}; kept {}. The log now opens with a receipt of the removal.", n, antes, summary.kept),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn audit_report(
    titular: Option<String>,
    agente: Option<String>,
    desde: Option<String>,
    ate: Option<String>,
    formato: &str,
    lang: &str,
    receipts: Option<PathBuf>,
    identity: Option<PathBuf>,
    mesmo_com_falhas: bool,
) -> Result<()> {
    use cleimesh_p2p::report;
    if formato != "md" && formato != "json" {
        return Err(anyhow::anyhow!("--format must be md or json").into());
    }
    let lang = report::Lang::parse(lang).ok_or_else(|| anyhow::anyhow!("--lang must be en or pt"))?;
    let day = day_ms;
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let node_key = node_key::aat_signing_key(&keypair)?;
    let subject = titular.as_deref().map(|t| cleimesh_p2p::subject_pseudonym(&node_key, t));
    // An agent named by PeerId is the holder of its token's key.
    let agent = agente.as_deref().map(|a| match a.parse() {
        Ok(peer) => node_key::holder_jwk(&peer).map(|j| j.thumbprint_uri()).unwrap_or_else(|_| a.to_string()),
        Err(_) => a.to_string(),
    });
    let filter = report::Filter {
        data_subject: subject.clone(),
        agent,
        since_ms: desde.as_deref().map(|d| day(d, false)).transpose()?,
        until_ms: ate.as_deref().map(|d| day(d, true)).transpose()?,
    };
    let built = report::build(&log, &node_key.verifying_key(), &filter);
    if !built.verified && !mesmo_com_falhas {
        for f in &built.failures {
            eprintln!("line {}: {}", f.line, f.reason);
        }
        return Err(anyhow::anyhow!("{} fails verification: no report from a log that may have been altered (--even-if-broken to print it anyway, flagged)", path.display()).into());
    }
    if formato == "json" {
        println!("{}", serde_json::to_string_pretty(&built)?);
    } else {
        print!("{}", report::to_markdown(&built, &keypair.public().to_peer_id().to_string(), subject.as_deref(), agente.as_deref(), lang));
    }
    Ok(())
}

/// A day as milliseconds since the epoch: its first instant, or its last if `end`.
fn day_ms(d: &str, end: bool) -> Result<u64> {
    let date = chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").map_err(|e| anyhow::anyhow!("Bad date {} (YYYY-MM-DD): {}", d, e))?;
    let time = if end { date.and_hms_milli_opt(23, 59, 59, 999) } else { date.and_hms_opt(0, 0, 0) }.expect("valid time");
    Ok(time.and_utc().timestamp_millis() as u64)
}

#[allow(clippy::too_many_arguments)]
fn audit_suggest(
    token: &Path,
    desde: Option<String>,
    ate: Option<String>,
    output: Option<PathBuf>,
    formato: &str,
    lang: &str,
    receipts: Option<PathBuf>,
    identity: Option<PathBuf>,
    mesmo_com_falhas: bool,
) -> Result<()> {
    use cleimesh_p2p::report::Lang;
    use cleimesh_p2p::suggest;
    if formato != "md" && formato != "json" {
        return Err(anyhow::anyhow!("--format must be md or json").into());
    }
    let lang = Lang::parse(lang).ok_or_else(|| anyhow::anyhow!("--lang must be en or pt"))?;
    let chain = read_chain_or_stdin(token)?;
    let leaf = chain.last().ok_or_else(|| anyhow::anyhow!("Chain {} is empty", token.display()))?;
    // Read unverified: the receipts, verified below, are what is trusted.
    let claims = aat::inspect(leaf).map_err(|e| anyhow::anyhow!("Cannot read the token: {}", e))?;
    let tools: Vec<String> = claims.tools().map_err(|e| anyhow::anyhow!("Token: {}", e))?.map(|t| t.keys().cloned().collect()).unwrap_or_default();
    let granted = cleimesh_p2p::grants::of(&claims).map_err(|e| anyhow::anyhow!("Token: {}", e))?;
    let holder = claims.cnf.jwk.thumbprint_uri();

    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let node_key = node_key::aat_signing_key(&node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?)?;
    let window = suggest::Window {
        since_ms: desde.as_deref().map(|d| day_ms(d, false)).transpose()?,
        until_ms: ate.as_deref().map(|d| day_ms(d, true)).transpose()?,
    };
    let found = suggest::suggest(&log, &node_key.verifying_key(), &node_key, &holder, &tools, &granted, &window);
    if !found.verified && !mesmo_com_falhas {
        for f in &found.failures {
            eprintln!("line {}: {}", f.line, f.reason);
        }
        return Err(anyhow::anyhow!("{} fails verification: no suggestion from a log that may have been altered (--even-if-broken to suggest anyway, flagged)", path.display()).into());
    }
    if let Some(out) = &output {
        std::fs::write(out, serde_json::to_string_pretty(&found.grants())?).map_err(|e| anyhow::anyhow!("Cannot write {}: {}", out.display(), e))?;
    }
    if formato == "json" {
        println!("{}", serde_json::to_string_pretty(&found)?);
        return Ok(());
    }
    print!("{}", suggest::to_text(&found, lang));
    let t = |en, pt| lang.pick(en, pt);
    let kept = found.kept_tools();
    if !found.narrows() {
        println!("\n{}", t("Nothing to narrow: the token is already the minimum the receipts show.", "Nada a reduzir: o token já é o mínimo que os recibos mostram."));
    } else if kept.is_empty() {
        println!(
            "\n{}",
            t(
                "No tool was used in the period: instead of deriving, let the token expire or revoke it.",
                "Nenhuma tool foi usada no período: em vez de derivar, deixe o token expirar ou revogue-o."
            )
        );
    } else {
        let grants_file = output.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| t("<file from -o>", "<arquivo de -o>").into());
        let tools: String = kept.iter().map(|t| format!(" --tool {}", t)).collect();
        let grants = if found.grants().is_empty() { String::new() } else { format!(" --grants {}", grants_file) };
        println!(
            "\n{}",
            t(
                "To issue the smaller token (nothing changes until you run it; the current holder derives):",
                "Para emitir o token menor (nada muda até você rodar; quem deriva é o portador atual):"
            )
        );
        println!(
            "  cleimesh token derive {} {}{}{} -o {}",
            token.display(),
            t("<PeerId of the new holder>", "<PeerId do novo portador>"),
            tools,
            grants,
            t("smaller.json", "menor.json")
        );
        if output.is_none() && !found.grants().is_empty() {
            println!("  {}", t("(run again with -o grants.json to write the suggested grants)", "(rode de novo com -o permissao.json para gravar as permissões sugeridas)"));
        }
    }
    Ok(())
}

fn audit_export(output: Option<PathBuf>, receipts: Option<PathBuf>, identity: Option<PathBuf>, unverified: bool) -> Result<()> {
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let anchor = node_key::aat_signing_key(&keypair)?.verifying_key();
    let report = cleimesh_receipt::verify_log(&log, &anchor);
    if !report.ok() && !unverified {
        return Err(anyhow::anyhow!(
            "{} of {} receipts failed verification in {} (see `audit verify`); export anyway with --unverified",
            report.failures.len(),
            report.lines,
            path.display()
        )
        .into());
    }
    let mut out = String::new();
    for line in cleimesh_receipt::read_lines(&path).map_err(|e| anyhow::anyhow!("{}", e))? {
        if let Ok(r) = cleimesh_receipt::Receipt::parse(&line) {
            out.push_str(&serde_json::to_string(&ocsf::event(&r, report.ok()))?);
            out.push('\n');
        }
    }
    match output {
        Some(file) => {
            std::fs::write(&file, out).map_err(|e| anyhow::anyhow!("Cannot write {}: {}", file.display(), e))?;
            eprintln!("{} OCSF {} events written to {}", report.lines, ocsf::OCSF_VERSION, file.display());
        }
        None => print!("{}", out),
    }
    Ok(())
}

fn audit_tail(count: usize, receipts: Option<PathBuf>, json: bool) -> Result<()> {
    let path = receipts_path(receipts)?;
    let lines = cleimesh_receipt::read_lines(&path).map_err(|e| anyhow::anyhow!("{}", e))?;
    for line in &lines[lines.len().saturating_sub(count)..] {
        if json {
            println!("{}", line);
            continue;
        }
        // Display only: `audit verify` is what vouches for a line.
        match cleimesh_receipt::Receipt::parse(line) {
            Ok(r) => println!("{}", describe_receipt(&r)),
            Err(e) => println!("unreadable line: {}", e),
        }
    }
    Ok(())
}

fn guard_paths(a: GuardPathArgs) -> Result<guard::Paths> {
    let dirs = directories::ProjectDirs::from("", "", "cleimesh").ok_or_else(|| anyhow::anyhow!("Cannot find the data and config directories"))?;
    let agent = a.agent.unwrap_or_default();
    let state = if agent == guard::AgentKind::ClaudeCode { "guard".to_string() } else { format!("guard-{}", agent.name()) };
    Ok(guard::Paths {
        dir: a.dir.unwrap_or_else(|| dirs.data_dir().join(state)),
        receipts: a.receipts.unwrap_or_else(|| dirs.data_dir().join("receipts").join(format!("{}.jsonl", agent.name()))),
        identity: identity_key_path(a.identity, node_key::NODE_KEY_FILE)?,
        config: a.config.unwrap_or_else(|| dirs.config_dir().join("guard").join(format!("{}.json", agent.name()))),
        agent,
    })
}

/// Claude Code: `.claude/settings.json`; Codex: `.codex/hooks.json`
/// (`$CODEX_HOME/hooks.json` for every project).
fn agent_settings_path(agent: guard::AgentKind, project: &Option<PathBuf>) -> Result<PathBuf> {
    let (dir, file) = match agent {
        guard::AgentKind::ClaudeCode => (".claude", "settings.json"),
        guard::AgentKind::Codex => (".codex", "hooks.json"),
        guard::AgentKind::AgentHook => {
            return Err(anyhow::anyhow!("AgentHook has no settings file to install into: register `cleimesh guard hook --agent agenthook` as a synchronous PreToolUse subscriber in your AgentHook publisher or collector; it reads the event on stdin and answers {{\"event_id\", \"decision\", \"reason\"}} on stdout").into())
        }
    };
    let home = || -> Result<PathBuf> { Ok(directories::BaseDirs::new().ok_or_else(|| anyhow::anyhow!("Cannot find the home directory"))?.home_dir().to_path_buf()) };
    Ok(match (project, agent) {
        (Some(p), _) => p.join(dir).join(file),
        (None, guard::AgentKind::Codex) => std::env::var_os("CODEX_HOME").map(PathBuf::from).map(Ok).unwrap_or_else(|| home().map(|h| h.join(dir)))?.join(file),
        (None, _) => home()?.join(dir).join(file),
    })
}

fn read_settings(path: &Path) -> Result<serde_json::Value> {
    match std::fs::read(path) {
        Ok(b) => Ok(serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("{} is not JSON: {}", path.display(), e))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_json::json!({})),
        Err(e) => Err(anyhow::anyhow!("Cannot read {}: {}", path.display(), e).into()),
    }
}

fn guard_command(cmd: GuardCommands) -> Result<()> {
    match cmd {
        GuardCommands::Hook { paths } => {
            // Any failure to even find the paths refuses too.
            let code = match guard_paths(paths) {
                Ok(p) => guard::run_hook(&p),
                Err(e) => {
                    eprintln!("cleimesh guard: refused because the guard could not decide ({e}); it fails closed");
                    2
                }
            };
            std::process::exit(code);
        }
        GuardCommands::Install { agent, project, print, yes } => {
            let path = agent_settings_path(agent, &project)?;
            let exe = std::env::current_exe().and_then(std::fs::canonicalize).map_err(|e| anyhow::anyhow!("Cannot find this binary: {}", e))?;
            let (settings, added) = guard::with_hook(read_settings(&path)?, guard::hook_entry(&exe, agent, &[]))?;
            let text = serde_json::to_string_pretty(&settings).map_err(|e| anyhow::anyhow!("{}", e))? + "\n";
            if print {
                print!("{text}");
                return Ok(());
            }
            if !added {
                println!("The guard is already in {}", path.display());
                return Ok(());
            }
            println!("Adds a PreToolUse hook to {}:\n  {} guard hook (before every tool call; refuses with exit 2, fails closed)\nReceipts: <data dir>/cleimesh/receipts/{}.jsonl. Settings already there are kept.", path.display(), exe.display(), agent.name());
            if !yes {
                use std::io::{BufRead, Write};
                print!("Go ahead? [y/N] ");
                std::io::stdout().flush().ok();
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line).map_err(|e| anyhow::anyhow!("{}", e))?;
                if !matches!(line.trim(), "y" | "Y" | "yes" | "sim" | "s") {
                    println!("Nothing changed.");
                    return Ok(());
                }
            }
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("Cannot create {}: {}", dir.display(), e))?;
            }
            std::fs::write(&path, text).map_err(|e| anyhow::anyhow!("Cannot write {}: {}", path.display(), e))?;
            match agent {
                guard::AgentKind::ClaudeCode => println!("Guard installed in {}. It applies to Claude Code sessions started from now on.", path.display()),
                guard::AgentKind::Codex => println!("Guard installed in {}. Codex runs a hook only after you trust it: open `/hooks` in Codex and trust the cleimesh guard entry. Codex's hosted web search doesn't go through hooks; a shell fetch (curl, gh) does.", path.display()),
                guard::AgentKind::AgentHook => {}
            }
        }
        GuardCommands::Uninstall { agent, project } => {
            let path = agent_settings_path(agent, &project)?;
            let (settings, removed) = guard::without_hook(read_settings(&path)?);
            if removed {
                std::fs::write(&path, serde_json::to_string_pretty(&settings).map_err(|e| anyhow::anyhow!("{}", e))? + "\n").map_err(|e| anyhow::anyhow!("Cannot write {}: {}", path.display(), e))?;
                println!("Guard removed from {}", path.display());
            } else {
                println!("No guard hook in {}", path.display());
            }
        }
        GuardCommands::Status { paths } => {
            let state = guard::status(&guard_paths(paths)?)?;
            if state.tainted.is_empty() {
                println!("No tainted sessions.");
            }
            for (session, step) in &state.tainted {
                match state.edited.get(session) {
                    Some(edit) => println!("{session}  tainted by receipt {step}; wrote files since (receipt {edit}): builds and tests refused"),
                    None => println!("{session}  tainted by receipt {step}"),
                }
            }
        }
        GuardCommands::Clear { sessions, all, reason, paths } => {
            if sessions.is_empty() && !all {
                return Err(anyhow::anyhow!("name the sessions to clear, or --all").into());
            }
            for s in guard::clear(&guard_paths(paths)?, &sessions, all, &reason)? {
                println!("Cleared {s}");
            }
        }
    }
    Ok(())
}

/// `cleimesh audit view`: the log as one HTML page.
fn audit_view(receipts: Option<PathBuf>, identity: Option<PathBuf>, out: PathBuf) -> Result<()> {
    let path = receipts_path(receipts)?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let lines: Vec<String> = String::from_utf8_lossy(log.strip_suffix(b"\n").unwrap_or(&log)).lines().map(str::to_string).collect();
    // Verify only against a key that exists: a viewer must not create one.
    let key = identity_key_path(identity, node_key::NODE_KEY_FILE)?;
    let verification = if key.exists() {
        let keypair = node_key::load_or_generate(&key)?;
        let anchor = node_key::aat_signing_key(&keypair)?.verifying_key();
        let report = cleimesh_receipt::verify_log(&log, &anchor);
        if report.ok() {
            view::Verification::Verified { signer: keypair.public().to_peer_id().to_string() }
        } else {
            view::Verification::Failed(report.failures)
        }
    } else {
        view::Verification::NotChecked(format!("No node key at {}: pass --identity with the key that signed this log.", key.display()))
    };
    let status = match &verification {
        view::Verification::Verified { .. } => "verified".to_string(),
        view::Verification::Failed(f) => format!("VERIFICATION FAILED on {} line(s)", f.len()),
        view::Verification::NotChecked(_) => "not verified (no node key)".to_string(),
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let html = view::render(&lines, &path.display().to_string(), &verification, now);
    std::fs::write(&out, html).map_err(|e| anyhow::anyhow!("Cannot write {}: {}", out.display(), e))?;
    println!("Wrote {} ({} receipts, {})", out.display(), lines.len(), status);
    if matches!(verification, view::Verification::Failed(_)) {
        return Err(anyhow::anyhow!("the log fails verification; the page marks the lines").into());
    }
    Ok(())
}

/// One human-readable line: UTC time, what happened, and short ids (the
/// end of a UUIDv7 step id, the start of a PeerId); `--json` has it all.
fn describe_receipt(r: &cleimesh_receipt::Receipt) -> String {
    let p = &r.params;
    let field = |v: &serde_json::Value| v.as_str().unwrap_or("-").to_string();
    let tail = |s: &str| s.get(s.len().saturating_sub(6)..).unwrap_or(s).to_string();
    let head = |s: &str| if s.len() > 14 { format!("{}…", &s[..14]) } else { s.to_string() };
    let when = chrono::DateTime::from_timestamp_millis(r.ts_ms as i64)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| r.ts_ms.to_string());
    let id = tail(&r.step_id);
    if r.action_id == cleimesh_receipt::PRUNE_ACTION_ID {
        return format!("{} [{}] PRUNED   {} receipt(s) before {} removed", when, id, p["removed_lines"], chrono::DateTime::from_timestamp_millis(p["removed_before_ms"].as_i64().unwrap_or(0)).map(|t| t.format("%Y-%m-%d").to_string()).unwrap_or_default());
    }
    if r.action_id == cleimesh_p2p::receipts::TAINT_CLEARED_ACTION_ID {
        let holder = field(&p["holder"]).replace("urn:ietf:params:oauth:jwk-thumbprint:sha-256:", "");
        return format!("{} [{}] CLEARED  {:<14} holder={} {}", when, id, "taint", head(&holder), field(&p["reason"]));
    }
    if r.action_id == cleimesh_p2p::receipts::WITHHELD_ACTION_ID {
        return format!("{} [{}] WITHHELD {:<14} definition changed since approved (now {})", when, id, field(&p["tool"]), head(&field(&p["tool_definition_sha256"])));
    }
    if r.action_id == "cleimesh.tool_result" {
        let outcome = if r.success { "succeeded" } else { "FAILED" };
        return format!("{} [{}] result   {:<14} {} (decision {})", when, id, field(&p["tool"]), outcome, tail(&field(&p["decision_step"])));
    }
    let caller = head(&field(&p["caller"]));
    match p["decision"].as_str() {
        Some("denied") => format!("{} [{}] DENIED   {:<14} caller={} {}", when, id, field(&p["tool"]), caller, field(&p["denial"])),
        _ => {
            let a = &p["authority"];
            let authority = match a["kind"].as_str() {
                Some("aat") => format!("aat depth={} holder={}", a["depth"], head(&field(&a["holder"]).replace("urn:ietf:params:oauth:jwk-thumbprint:sha-256:", ""))),
                Some(kind) => kind.to_string(),
                None => "-".into(),
            };
            format!("{} [{}] allowed  {:<14} caller={} {}", when, id, field(&p["tool"]), caller, authority)
        }
    }
}

/// A chain file: the tokens, root first.
#[derive(serde::Serialize, serde::Deserialize)]
struct ChainFile {
    chain: Vec<String>,
}

fn read_chain(path: &Path) -> Result<Vec<String>> {
    let json = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("Cannot read chain {}: {}", path.display(), e))?;
    parse_chain(&json, &path.display().to_string())
}

/// `read_chain`, or the chain on standard input when `path` is `-`: the node
/// user cannot open the agent's 0600 token, but the agent's user can pipe it.
fn read_chain_or_stdin(path: &Path) -> Result<Vec<String>> {
    if path != Path::new("-") {
        return read_chain(path);
    }
    let mut json = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut json).map_err(|e| anyhow::anyhow!("Cannot read chain from standard input: {}", e))?;
    parse_chain(&json, "from standard input")
}

fn parse_chain(json: &str, name: &str) -> Result<Vec<String>> {
    let file: ChainFile = serde_json::from_str(json).map_err(|e| anyhow::anyhow!("Invalid chain {}: {}", name, e))?;
    Ok(file.chain)
}

fn write_chain(chain: Vec<String>, output: Option<PathBuf>) -> Result<()> {
    let json = serde_json::to_string_pretty(&ChainFile { chain })?;
    match output {
        Some(path) => {
            std::fs::write(&path, json).map_err(|e| anyhow::anyhow!("Cannot write {}: {}", path.display(), e))?;
            eprintln!("Chain written to {}", path.display());
        }
        None => println!("{}", json),
    }
    Ok(())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn holder(peer: &str) -> Result<aat::Jwk> {
    let peer = peer.parse().map_err(|e| anyhow::anyhow!("Invalid peer ID {}: {}", peer, e))?;
    node_key::holder_jwk(&peer)
}

impl TokenGrant {
    fn tools(&self) -> Result<aat::Tools> {
        let mut tools: aat::Tools = match &self.constrained {
            Some(json) => serde_json::from_str(json).map_err(|e| anyhow::anyhow!("Invalid --tools: {}", e))?,
            None => aat::Tools::new(),
        };
        for tool in &self.tools {
            if tools.insert(tool.clone(), Default::default()).is_some() {
                return Err(anyhow::anyhow!("Tool {} given twice", tool).into());
            }
        }
        if tools.is_empty() {
            return Err(anyhow::anyhow!("Grant at least one tool (--tool or --tools)").into());
        }
        Ok(tools)
    }

    /// The sandbox grants for every granted tool, empty if no sandbox flag
    /// was given. Directories are made absolute here, so the token names
    /// exactly what the node will check.
    fn sandbox_grants(&self, tools: &aat::Tools) -> Result<cleimesh_p2p::grants::Grants> {
        if let Some(path) = &self.grants {
            let json = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
            let grants: cleimesh_p2p::grants::Grants = serde_json::from_str(&json).map_err(|e| anyhow::anyhow!("Invalid grants {}: {}", path.display(), e))?;
            if let Some(unknown) = grants.keys().find(|t| !tools.contains_key(*t)) {
                return Err(anyhow::anyhow!("{}: tool {} is not granted by this token (add --tool {})", path.display(), unknown, unknown).into());
            }
            if let Some(dir) = grants.values().flat_map(|g| g.read.iter().chain(&g.write)).find(|d| !Path::new(d).is_absolute()) {
                return Err(anyhow::anyhow!("{}: directory {} must be absolute", path.display(), dir).into());
            }
            return Ok(grants);
        }
        let absolute = |dirs: &[PathBuf]| -> Result<Vec<String>> {
            dirs.iter()
                .map(|d| std::path::absolute(d).map(|p| p.to_string_lossy().into_owned()).map_err(|e| anyhow::anyhow!("Bad directory {}: {}", d.display(), e).into()))
                .collect()
        };
        let grant = cleimesh_p2p::grants::ToolGrant {
            read: absolute(&self.read)?,
            write: absolute(&self.write)?,
            network: self.network || !self.hosts.is_empty(),
            hosts: self.hosts.clone(),
            private: self.allow_private,
            max_instructions: self.max_instructions,
            max_memory_bytes: self.max_memory,
            timeout_ms: self.timeout_ms,
            taints: self.taints,
            clean_only: self.clean_only,
            // Narrower tainted rules come from a grants file (--grants) or `mcp add --when-tainted`.
            when_tainted: Default::default(),
        };
        if grant == Default::default() {
            return Ok(Default::default());
        }
        if let Some(unknown) = self.sandbox_for.iter().find(|t| !tools.contains_key(*t)) {
            return Err(anyhow::anyhow!("--sandbox-for {}: that tool is not granted by this token", unknown).into());
        }
        Ok(tools.keys().filter(|t| self.sandbox_for.is_empty() || self.sandbox_for.contains(t)).map(|t| (t.clone(), grant.clone())).collect())
    }
}

fn sandbox_entry(grants: &cleimesh_p2p::grants::Grants) -> Vec<serde_json::Value> {
    if grants.is_empty() { Vec::new() } else { vec![cleimesh_p2p::grants::entry(grants)] }
}

fn token_issue(holder_peer: String, grant: TokenGrant, max_depth: u32, identity: Option<PathBuf>) -> Result<()> {
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::NODE_KEY_FILE)?)?;
    let iss = format!("urn:cleimesh:node:{}", keypair.public().to_peer_id());
    let tools = grant.tools()?;
    let extra = sandbox_entry(&grant.sandbox_grants(&tools)?);
    let root = aat::issue_root_with(&node_key::aat_signing_key(&keypair)?, &iss, &holder(&holder_peer)?, tools, extra, unix_now(), grant.ttl, max_depth)
        .map_err(|e| anyhow::anyhow!("Cannot issue token: {}", e))?;
    write_chain(vec![root], grant.output)
}

fn token_derive(chain: PathBuf, holder_peer: String, grant: TokenGrant, max_depth: Option<u32>, identity: Option<PathBuf>) -> Result<()> {
    let mut tokens = read_chain(&chain)?;
    let parent = tokens.last().ok_or_else(|| anyhow::anyhow!("Chain {} is empty", chain.display()))?;
    let keypair = node_key::load_or_generate(&identity_key_path(identity, node_key::CLIENT_KEY_FILE)?)?;
    let tools = grant.tools()?;
    let grants = grant.sandbox_grants(&tools)?;
    // The node would refuse a wider grant at call time; say so now. Reading
    // our own parent unverified is fine: the node verifies the chain.
    let parent_claims = aat::inspect(parent).map_err(|e| anyhow::anyhow!("Cannot read the parent token: {}", e))?;
    let parent_grants = cleimesh_p2p::grants::of(&parent_claims).map_err(|e| anyhow::anyhow!("Parent token: {}", e))?;
    cleimesh_p2p::grants::check_narrows(&grants, &parent_grants).map_err(|e| anyhow::anyhow!("Cannot derive token: {}", e))?;
    let extra = sandbox_entry(&grants);
    let child = aat::derive_with(parent, &node_key::aat_signing_key(&keypair)?, &holder(&holder_peer)?, tools, extra, unix_now(), grant.ttl, max_depth)
        .map_err(|e| anyhow::anyhow!("Cannot derive token: {}", e))?;
    tokens.push(child);
    write_chain(tokens, grant.output)
}

#[allow(clippy::too_many_arguments)]
async fn capability_grant(
    peer: String,
    resource: String,
    actions: String,
    max_calls: Option<u64>,
    max_duration: Option<u64>,
    ttl: Option<u64>,
    rate_limit: Option<u64>,
    rate_window: Option<u64>,
    identity: Option<PathBuf>,
    output: Option<PathBuf>,
) -> Result<()> {
    use cleimesh_p2p::auth::{Capability, Constraints, RateLimit};
    use std::time::{SystemTime, UNIX_EPOCH};

    let subject = peer.parse()
        .map_err(|e| anyhow::anyhow!("Invalid peer ID {}: {}", peer, e))?;
    let action_list: Vec<String> = actions.split(',').map(|s| s.trim().to_string()).collect();

    let constraints = Constraints {
        max_calls,
        max_duration_ms: max_duration,
        allowed_args: None,
        rate_limit: rate_limit.zip(rate_window).map(|(calls, window)| RateLimit {
            calls_per_window: calls,
            window_ms: window,
        }),
        expiration: ttl.map(|t| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() + t
        }),
    };

    // Signed with the node's own key: only `cleimesh start` with this key
    // honors it.
    let keypair = cleimesh_p2p::node_key::load_or_generate(&identity_key_path(identity, cleimesh_p2p::node_key::NODE_KEY_FILE)?)?;
    let cap = Capability::issue(&keypair, &subject, resource, action_list, constraints)?;
    let json = serde_json::to_string_pretty(&cap)?;

    match output {
        Some(path) => {
            std::fs::write(&path, json)
                .map_err(|e| anyhow::anyhow!("Cannot write {}: {}", path.display(), e))?;
            eprintln!("Capability for {} on {} written to {}", cap.subject, cap.resource, path.display());
        }
        None => println!("{}", json),
    }
    Ok(())
}

/// `cleimesh flow-check`: one decision from the node's flow-label rule.
fn flow_check() -> Result<()> {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
    let req: serde_json::Value = serde_json::from_str(&input).map_err(|e| anyhow::anyhow!("invalid input: {}", e))?;
    let tool = req["tool"].as_str().ok_or_else(|| anyhow::anyhow!("missing tool"))?;
    let decide = || -> std::result::Result<(), String> {
        let jwk = aat::Jwk::from_key(&aat::SigningKey::from_bytes(&[9; 32]).verifying_key());
        let mut chain = Vec::new();
        for labels in req["links"].as_array().ok_or("missing links")? {
            let mut details = vec![serde_json::json!({"type": "attenuating_agent_token", "tools": {tool: {}}})];
            if !labels.is_null() {
                let grant: cleimesh_p2p::grants::ToolGrant = serde_json::from_value(labels.clone()).map_err(|e| e.to_string())?;
                details.push(cleimesh_p2p::grants::entry(&cleimesh_p2p::grants::Grants::from([(tool.to_string(), grant)])));
            }
            let claims: aat::Claims = serde_json::from_value(serde_json::json!({
                "jti": "j", "iss": "urn:x", "iat": 0, "exp": 1, "cnf": {"jwk": jwk},
                "del_depth": 0, "del_max_depth": 3, "authorization_details": details,
            }))
            .map_err(|e| e.to_string())?;
            chain.push(claims);
        }
        let (leaf, _) = cleimesh_p2p::grants::effective(&chain, tool)?;
        if req["tainted"] == true && leaf.clean_only {
            cleimesh_p2p::grants::tainted_admits(&chain, tool, &req["arguments"])?;
        }
        Ok(())
    };
    let out = match decide() {
        Ok(()) => serde_json::json!({"decision": "permit"}),
        Err(reason) => serde_json::json!({"decision": "deny", "reason": reason}),
    };
    println!("{}", out);
    Ok(())
}

/// `cleimesh audit settle`: a person's settlement of an unknown outcome.
#[allow(clippy::too_many_arguments)]
fn audit_settle(step: &str, succeeded: bool, evidence: &str, evidence_file: Option<PathBuf>, by: Option<String>, correct: bool, receipts: Option<PathBuf>, identity: Option<PathBuf>) -> Result<()> {
    if evidence.trim().is_empty() {
        return Err(anyhow::anyhow!("--evidence: say how the outcome was checked").into());
    }
    let path = receipts_path(receipts.clone())?;
    let log = std::fs::read(&path).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", path.display(), e))?;
    let supersedes = if correct {
        // Only a settled result can be corrected; the first settlement stays in the log.
        match cleimesh_p2p::receipts::settlements(&log).get(step) {
            Some(prev) => Some(prev.clone()),
            None => return Err(anyhow::anyhow!("{} has no settlement to correct (settle it without --correct)", step).into()),
        }
    } else {
        if !cleimesh_p2p::receipts::unsettled(&log).iter().any(|s| s == step) {
            return Err(anyhow::anyhow!("{} is not a result with an unknown outcome waiting to be settled (see `cleimesh audit tail`; to correct a settlement, add --correct)", step).into());
        }
        None
    };
    let (evidence_sha256, evidence_name) = match &evidence_file {
        Some(f) => {
            let bytes = std::fs::read(f).map_err(|e| anyhow::anyhow!("Cannot read {}: {}", f.display(), e))?;
            (Some(cleimesh_receipt::sha256_hex(&bytes)), f.file_name().map(|n| n.to_string_lossy().into_owned()))
        }
        None => (None, None),
    };
    let settled_by = by.or_else(|| std::env::var("USER").ok()).or_else(|| std::env::var("USERNAME").ok()).unwrap_or_else(|| "unknown".into());
    let settlement = cleimesh_p2p::receipts::Settlement { succeeded, evidence: evidence.to_string(), settled_by, evidence_sha256, evidence_name, supersedes };
    let config = P2PConfig {
        listen_addresses: Vec::new(),
        enable_mdns: false,
        identity_key_path: Some(identity_key_path(identity, node_key::NODE_KEY_FILE)?),
        receipts_path: Some(path),
        ..P2PConfig::default()
    };
    let mut node = CleiMeshNode::new(config, AgentIdentity::new("cli-settle"))?;
    node.settle(step, &settlement).map_err(|e| anyhow::anyhow!("{}", e))?;
    println!("Settled {}: {}", step, if succeeded { "succeeded" } else { "failed" });
    Ok(())
}

