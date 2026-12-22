"""Bliss Recon Toolkit."""
# En Termux no existe /etc/resolv.conf: se usan DNS publicos
try:
    import dns.resolver

    try:
        dns.resolver.get_default_resolver()
    except dns.resolver.NoResolverConfiguration:
        _resolver = dns.resolver.Resolver(configure=False)
        _resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        dns.resolver.default_resolver = _resolver
except ImportError:
    pass
