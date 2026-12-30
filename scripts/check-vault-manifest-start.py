#!/usr/bin/env python3
"""Start Vault the way k8s/vault/statefulset.yml describes it, with docker.

The manifest shipped for a long time without starting at all (#1133): nothing
ran it. This reads the image, command, args, environment, user, security context,
volumes and readiness probe from the manifest itself, so it cannot drift from
what it checks. It then initialises Vault, unseals it, stores a value, replaces
the container (as a pod roll does), unseals again and reads the value back.

A field this script does not translate is an error, not something to skip:
otherwise a new setting could break the pod while the check stays green.

What docker does not reproduce: admission (Pod Security, NetworkPolicy), and the
`RuntimeDefault` seccomp profile is docker's default rather than the node's.

Usage:
    check-vault-manifest-start.py               # needs docker and openssl
    check-vault-manifest-start.py --manifest F  # another copy of the manifest
    check-vault-manifest-start.py --self-test   # the translation only
"""

import argparse
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

try:
    import yaml
except ImportError:  # pragma: no cover - environment problem, not a finding
    sys.exit(
        "PyYAML is required by this check but is not installed.\n"
        "Install it with: python3 -m pip install pyyaml"
    )

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(REPO_ROOT, "k8s", "vault", "statefulset.yml")
# cert-manager issues this Secret on a cluster; here it is generated.
TLS_SECRET = "vault-tls"
TIMEOUT = 90


class Unsupported(Exception):
    """The manifest says something this script would silently not reproduce."""


class CheckFailed(Exception):
    pass


def only(mapping, allowed, where):
    unknown = sorted(set(mapping) - set(allowed))
    if unknown:
        raise Unsupported(f"{where}: {', '.join(unknown)} is not reproduced by this check")


def translate(documents):
    """Turn the manifest into what `docker run` needs. Pure, so it can be tested."""
    by_kind = {}
    for doc in filter(None, documents):
        by_kind.setdefault(doc["kind"], []).append(doc)
    if len(by_kind.get("StatefulSet", [])) != 1:
        raise Unsupported("expected exactly one StatefulSet")
    configmaps = {d["metadata"]["name"]: d.get("data", {}) for d in by_kind.get("ConfigMap", [])}
    spec = by_kind["StatefulSet"][0]["spec"]
    pod = spec["template"]["spec"]
    only(pod, ["serviceAccountName", "automountServiceAccountToken", "securityContext",
               "containers", "volumes"], "pod spec")
    if len(pod["containers"]) != 1:
        raise Unsupported("expected exactly one container")
    c = pod["containers"][0]
    only(c, ["name", "image", "command", "args", "securityContext", "env", "ports",
             "volumeMounts", "readinessProbe"], "container")

    pod_sc = pod.get("securityContext", {})
    sc = c.get("securityContext", {})
    only(pod_sc, ["runAsNonRoot", "runAsUser", "runAsGroup", "fsGroup", "seccompProfile"],
         "pod securityContext")
    only(sc, ["runAsNonRoot", "runAsUser", "runAsGroup", "allowPrivilegeEscalation",
              "capabilities", "readOnlyRootFilesystem", "seccompProfile"],
         "container securityContext")
    merged = {**pod_sc, **sc}
    for profile in (pod_sc.get("seccompProfile"), sc.get("seccompProfile")):
        if profile and profile != {"type": "RuntimeDefault"}:
            raise Unsupported("only the RuntimeDefault seccomp profile is reproduced")

    run = []
    uid, gid, fs_group = (merged.get(k) for k in ("runAsUser", "runAsGroup", "fsGroup"))
    if merged.get("runAsNonRoot") and not uid:
        raise Unsupported("runAsNonRoot without a non-zero runAsUser")
    if uid is not None:
        run += ["--user", f"{uid}:{gid}" if gid is not None else str(uid)]
    if fs_group is not None:
        run += ["--group-add", str(fs_group)]
    if sc.get("readOnlyRootFilesystem"):
        run += ["--read-only"]
    if sc.get("allowPrivilegeEscalation") is False:
        run += ["--security-opt", "no-new-privileges"]
    caps = sc.get("capabilities", {})
    only(caps, ["add", "drop"], "capabilities")
    for cap in caps.get("drop", []):
        run += ["--cap-drop", cap]
    for cap in caps.get("add", []):
        run += ["--cap-add", cap]

    env = {}
    for item in c.get("env", []):
        only(item, ["name", "value"], f"env {item.get('name')}")
        env[item["name"]] = item.get("value", "")
        run += ["-e", f"{item['name']}={env[item['name']]}"]

    # Kubernetes `command` replaces the image's ENTRYPOINT, `args` its CMD.
    command, args = c.get("command", []), c.get("args", [])
    if any("$(" in part for part in command + args):
        raise Unsupported("$(VAR) expansion in command or args")
    if command:
        run += ["--entrypoint", command[0]]
    tail = command[1:] + args

    declared = {}
    for volume in pod.get("volumes", []):
        if "configMap" in volume:
            only(volume["configMap"], ["name"], f"volume {volume['name']}")
            name = volume["configMap"]["name"]
            if name not in configmaps:
                raise Unsupported(f"ConfigMap {name} is not in the manifest")
            declared[volume["name"]] = ("files", configmaps[name])
        elif "secret" in volume:
            only(volume["secret"], ["secretName"], f"volume {volume['name']}")
            if volume["secret"]["secretName"] != TLS_SECRET:
                raise Unsupported(f"secret volume other than {TLS_SECRET}")
            declared[volume["name"]] = ("tls", None)
        elif "emptyDir" in volume and not volume["emptyDir"]:
            declared[volume["name"]] = ("empty", None)
        else:
            raise Unsupported(f"volume {volume['name']}: this volume type")
    for claim in spec.get("volumeClaimTemplates", []):
        declared[claim["metadata"]["name"]] = ("claim", None)

    mounts = []
    for mount in c.get("volumeMounts", []):
        only(mount, ["name", "mountPath", "readOnly"], f"volumeMount {mount.get('name')}")
        kind, data = declared[mount["name"]]
        # ConfigMap and Secret volumes are read-only on a cluster whatever the mount says.
        read_only = kind in ("files", "tls") or mount.get("readOnly", False)
        mounts.append({"name": mount["name"], "path": mount["mountPath"], "kind": kind,
                       "data": data, "read_only": read_only})

    probe = c.get("readinessProbe")
    if probe:
        only(probe, ["httpGet", "initialDelaySeconds", "periodSeconds", "timeoutSeconds",
                     "failureThreshold", "successThreshold"], "readinessProbe")
        probe = probe["httpGet"]
        only(probe, ["path", "port", "scheme"], "readinessProbe.httpGet")
    else:
        raise Unsupported("no readinessProbe to check")
    port = probe["port"]
    if isinstance(port, str):
        port = next(p["containerPort"] for p in c["ports"] if p.get("name") == port)

    return {"image": c["image"], "run": run, "tail": tail, "env": env, "mounts": mounts,
            "fs_group": fs_group, "probe": (probe.get("scheme", "HTTP").lower(), port, probe["path"])}


def docker(*args, stdin=None, env=None, check=True):
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                            env={**os.environ, **(env or {})}, timeout=600)
    if check and result.returncode != 0:
        # Only the subcommand: arguments and output may carry key material.
        raise CheckFailed(f"docker {args[0]} failed: {result.stderr.strip()[-600:]}")
    return result


class Pod:
    def __init__(self, plan, work):
        self.plan = plan
        self.work = work
        self.id = f"axiam-vault-check-{secrets.token_hex(4)}"
        self.volumes = []

    def prepare_volumes(self):
        """Fill and own the volumes as the kubelet would, from a root helper."""
        cert, key = os.path.join(self.work, "tls.crt"), os.path.join(self.work, "tls.key")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
             "-nodes", "-days", "1", "-subj", "/CN=vault", "-addext",
             "subjectAltName=IP:127.0.0.1,DNS:localhost,DNS:vault.axiam.svc.cluster.local",
             "-keyout", key, "-out", cert],
            check=True, capture_output=True,
        )
        with open(cert) as f:
            cert_pem = f.read()
        with open(key) as f:
            key_pem = f.read()
        group = self.plan["fs_group"]
        for mount in self.plan["mounts"]:
            volume = f"{self.id}-{mount['name']}"
            docker("volume", "create", volume)
            self.volumes.append(volume)
            files = mount["data"] or {}
            if mount["kind"] == "tls":
                files = {"tls.crt": cert_pem, "tls.key": key_pem, "ca.crt": cert_pem}
            for name, content in files.items():
                # The name is passed as an argument, never as shell text.
                self.as_root(volume, 'cat > "/v/$1"; chmod 0644 "/v/$1"', name, stdin=content)
            if group is not None:
                mode = "2755" if mount["kind"] in ("files", "tls") else "2775"
                self.as_root(volume, f"chown 0:{int(group)} /v; chmod {mode} /v")

    def as_root(self, volume, script, *args, stdin=None):
        docker("run", "--rm", "-i", "--user", "0", "--network", "none",
               "--mount", f"type=volume,src={volume},dst=/v,volume-nocopy",
               "--entrypoint", "sh", self.plan["image"], "-c", script, "sh", *args, stdin=stdin or "")

    def start(self):
        args = ["run", "-d", "--name", self.id, "-p", f"127.0.0.1::{self.plan['probe'][1]}"]
        args += self.plan["run"]
        for mount in self.plan["mounts"]:
            volume = f"{self.id}-{mount['name']}"
            option = f"type=volume,src={volume},dst={mount['path']},volume-nocopy"
            args += ["--mount", option + (",readonly" if mount["read_only"] else "")]
        docker(*args, self.plan["image"], *self.plan["tail"])
        published = docker("port", self.id, str(self.plan["probe"][1]), check=False).stdout
        self.host_port = published.split()[0].rsplit(":", 1)[-1] if published.strip() else None

    def probe(self):
        scheme, _, path = self.plan["probe"]
        context = ssl.create_default_context(cafile=os.path.join(self.work, "tls.crt"))
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )
        try:
            with opener.open(f"{scheme}://127.0.0.1:{self.host_port}{path}", timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code
        except OSError:
            return None

    def wait_for(self, status, what):
        deadline = time.monotonic() + TIMEOUT
        seen = None
        while time.monotonic() < deadline:
            running = docker("inspect", "-f", "{{.State.Running}}", self.id).stdout.strip()
            if running != "true":
                raise CheckFailed(f"{what}: the container exited")
            seen = self.probe()
            if seen == status:
                print(f"ok  {what} (readiness probe answers {status})")
                return
            time.sleep(1)
        raise CheckFailed(f"{what}: the readiness probe answered {seen}, expected {status}")

    def vault(self, *args, stdin=None, token=None):
        # The token travels in the environment of the docker client, never in argv.
        env = ["-e", "VAULT_TOKEN"] if token else []
        return docker("exec", "-i", "-e", "VAULT_CACERT=/vault/tls/ca.crt", *env, self.id,
                      "vault", *args, stdin=stdin, env={"VAULT_TOKEN": token} if token else None)

    def unseal(self, key):
        self.vault("write", "sys/unseal", "key=-", stdin=key)

    def logs(self):
        result = docker("logs", "--tail", "25", self.id, check=False)
        return (result.stdout + result.stderr).strip()

    def remove(self):
        docker("rm", "-f", "-v", self.id, check=False)

    def cleanup(self):
        self.remove()
        for volume in self.volumes:
            docker("volume", "rm", "-f", volume, check=False)


def lifecycle(pod):
    pod.start()
    # Vault's own codes on /v1/sys/health: 501 uninitialised, 503 sealed, 200 active.
    pod.wait_for(501, "started, not initialised")
    init = json.loads(pod.vault("operator", "init", "-key-shares=1", "-key-threshold=1",
                                "-format=json").stdout)
    key, token = init["unseal_keys_b64"][0], init["root_token"]
    pod.wait_for(503, "initialised, sealed")
    pod.unseal(key)
    pod.wait_for(200, "unsealed")

    value = secrets.token_hex(16)
    pod.vault("secrets", "enable", "-path=check", "kv-v2", token=token)
    pod.vault("kv", "put", "check/restart", "value=-", stdin=value, token=token)

    # A pod roll: stop, throw the container away, start another on the same volumes.
    docker("stop", "-t", "30", pod.id)
    code = docker("inspect", "-f", "{{.State.ExitCode}}", pod.id).stdout.strip()
    if code != "0":
        raise CheckFailed(f"Vault did not stop cleanly on SIGTERM (exit {code})")
    pod.remove()
    pod.start()
    pod.wait_for(503, "replaced, sealed again")
    pod.unseal(key)
    pod.wait_for(200, "unsealed again")
    if pod.vault("kv", "get", "-field=value", "check/restart", token=token).stdout.strip() != value:
        raise CheckFailed("the value stored before the restart did not come back")
    print("ok  the stored value survived the restart")


def self_test():
    def manifest(container=None, volume=None):
        base = {"name": "vault", "image": "img", "args": ["server"],
                "securityContext": {"capabilities": {"drop": ["ALL"]},
                                    "readOnlyRootFilesystem": True,
                                    "allowPrivilegeEscalation": False},
                "readinessProbe": {"httpGet": {"path": "/h", "port": 8200, "scheme": "HTTPS"}},
                "volumeMounts": [{"name": "v", "mountPath": "/v"}]}
        base.update(container or {})
        return [{"kind": "StatefulSet", "spec": {"template": {"spec": {
            "securityContext": {"runAsNonRoot": True, "runAsUser": 100, "runAsGroup": 1000,
                                "fsGroup": 1000},
            "containers": [base], "volumes": [volume or {"name": "v", "emptyDir": {}}]}}}}]

    def refused(documents):
        try:
            translate(documents)
        except Unsupported:
            return True
        return False

    plan = translate(manifest())
    joined = " ".join(plan["run"])
    for flag in ("--user 100:1000", "--group-add 1000", "--read-only", "--cap-drop ALL",
                 "--security-opt no-new-privileges"):
        assert flag in joined, flag
    # `args` alone keeps the image entrypoint; `command` replaces it.
    assert "--entrypoint" not in plan["run"] and plan["tail"] == ["server"]
    plan = translate(manifest({"command": ["vault", "server"], "args": ["-x"]}))
    assert plan["run"][-2:] == ["--entrypoint", "vault"] and plan["tail"] == ["server", "-x"]
    assert plan["probe"] == ("https", 8200, "/h")
    assert refused(manifest({"workingDir": "/x"}))
    assert refused(manifest({"env": [{"name": "A", "valueFrom": {}}]}))
    assert refused(manifest({"securityContext": {"privileged": True}}))
    assert refused(manifest(volume={"name": "v", "hostPath": {"path": "/x"}}))
    print("self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", default=MANIFEST)
    parser.add_argument("--self-test", action="store_true")
    options = parser.parse_args()
    if options.self_test:
        self_test()
        return 0
    with open(options.manifest) as f:
        documents = list(yaml.safe_load_all(f))
    try:
        plan = translate(documents)
    except Unsupported as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1
    print(f"image {plan['image']}, {' '.join(plan['run'])}, then: {' '.join(plan['tail'])}")
    with tempfile.TemporaryDirectory() as work:
        pod = Pod(plan, work)
        try:
            pod.prepare_volumes()
            lifecycle(pod)
        except CheckFailed as error:
            print(f"FAIL  {error}\n--- container log (last lines)\n{pod.logs()}", file=sys.stderr)
            return 1
        finally:
            pod.cleanup()
    print("Vault starts, initialises, unseals and survives a restart as the manifest describes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
