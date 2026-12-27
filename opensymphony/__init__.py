"""OpenSymphony — high-concurrency heterogeneous multi-role AI agent engine."""

__version__ = "0.4.0a1"

HONEST_SECURITY_BOUNDARIES: tuple[str, ...] = (
    (
        "Application-level mandatory ExecutionGate, workspace path/symlink guards, SSRF IP pinning, "
        "and Scout env-scrubbing subprocess isolation — NOT a kernel container/MicroVM sandbox."
    ),
    (
        "Same-UID host processes can access user files on disk; 0700/0600 permissions protect only "
        "against other OS users."
    ),
    (
        "Scout subprocess isolation prevents env-var API key exposure and privileged tool access; "
        "it does not isolate native parser RCE from same-UID disk/raw sockets."
    ),
    "Manual execution of untrusted repository scripts outside OpenSymphony is out of scope.",
)

__all__ = ["HONEST_SECURITY_BOUNDARIES", "__version__"]
