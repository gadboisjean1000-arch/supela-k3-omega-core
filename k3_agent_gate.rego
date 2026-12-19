package supela.k3.agent

default allow := false

# Adapter le préfixe canonique à ton environnement local (slashes normalisés)
allowed_prefixes := [
    "D:/dev/ui-studio-0pmu/sandbox/",
    "/home/antigravity/supela/sandbox/",
]

allow if {
    is_string(input.wal_entry_hash)
    count(input.wal_entry_hash) == 64
    is_number(input.ttl_ms)
    input.ttl_ms > 0
    input.ttl_ms <= 5000
    input.action == "write_file"
    is_string(input.target_path)
    is_string(input.content)
    count(input.content) <= 65536
    path_allowed(input.target_path)
    not contains_traversal(input.target_path)
}

path_allowed(p) if {
    some prefix in allowed_prefixes
    startswith(p, prefix)
}

contains_traversal(p) if {
    contains(p, "..")
}
