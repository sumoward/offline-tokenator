"""Narrow secret access: a connector can only read secrets in its own namespace."""

SERVICE = "offline-tokenator"


class VaultError(Exception):
    pass


class MemoryBackend:
    """For tests and mocks only."""

    def __init__(self):
        self._items = {}

    def get_password(self, service, name):
        return self._items.get((service, name))

    def set_password(self, service, name, value):
        self._items[(service, name)] = value


def os_keyring():
    """The OS keyring. Fails closed rather than falling back to plaintext storage."""
    try:
        import keyring
    except ImportError as exc:
        raise VaultError("install the 'keyring' extra to use the OS keyring") from exc
    backend = keyring.get_keyring()
    module = type(backend).__module__
    insecure = ("keyring.backends.fail", "keyring.backends.null", "keyrings.alt", "keyring.backends.chainer")
    if module.startswith(insecure):
        secure = [
            b for b in getattr(backend, "backends", [])
            if type(b).__module__.startswith(
                ("keyring.backends.SecretService", "keyring.backends.libsecret", "keyring.backends.Windows",
                 "keyring.backends.macOS", "keyring.backends.kwallet")
            )
        ]
        if not secure:
            raise VaultError(f"no secure keyring available ({module})")
        return secure[0]
    return backend


class Vault:
    def __init__(self, backend):
        self._backend = backend

    def store(self, connector: str, name: str, value: str) -> None:
        self._backend.set_password(SERVICE, self._key(connector, name), value)

    def token_getter(self, connector: str, declared: frozenset):
        """A callable limited to one connector's declared secret names."""

        def get(name: str) -> str:
            if name not in declared:
                raise VaultError(f"{connector} did not declare secret {name!r}")
            value = self._backend.get_password(SERVICE, self._key(connector, name))
            if value is None:
                raise VaultError(f"no secret {name!r} stored for {connector}")
            return value

        return get

    @staticmethod
    def _key(connector: str, name: str) -> str:
        if "/" in connector or "/" in name:
            raise VaultError("connector and secret names cannot contain '/'")
        return f"{connector}/{name}"
