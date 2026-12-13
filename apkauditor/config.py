"""Optional TOML config for common CLI options.

Only used when explicitly passed with ``--config`` (no implicit
discovery, so a stray file never changes a CI run). The format is a
flat table of string/boolean keys::

    fail_on = "high"
    json = "report.json"
    html = "report.html"
    sarif = "report.sarif"
    rules = "rules.json"
    no_fail = false
    max_apk_bytes = 1000000000
    max_entry_bytes = 60000000
    max_total_bytes = 256000000
    max_zip_entries = 200000
    max_strings = 2000000

Validation is strict: unknown keys, wrong types, an unknown
``fail_on`` severity and malformed TOML are all errors, never
silently ignored. Command-line flags always override config values.
Path values are resolved relative to the config file's directory
(see cli.py), so a checked-in config works from any working
directory. Keys that do not apply to a subcommand (e.g. ``html``
with ``diff``) are ignored for that run.

Parsing uses :mod:`tomllib` where available (Python 3.11+); on 3.10
a small built-in parser accepts exactly the flat string/boolean
subset above and rejects everything else, keeping the tool
stdlib-only on every supported Python.
"""
import re
from .checks import ORDER

MAX_CONFIG_BYTES=262_144
_STRING_KEYS=('json','html','sarif','rules','fail_on')
_BOOL_KEYS=('no_fail',)
# Resource-limit keys (positive integers; see cli.LIMIT_DEFAULTS).
# Upper bounds keep a typo from silently disabling the guards.
_INT_KEYS={'max_apk_bytes':4_294_967_295,'max_entry_bytes':4_294_967_295,
           'max_total_bytes':4_294_967_295,'max_zip_entries':10_000_000,
           'max_strings':100_000_000}
CONFIG_KEYS=_STRING_KEYS+_BOOL_KEYS+tuple(_INT_KEYS)

def _fail(msg): raise ValueError('config: '+msg)

def _parse_toml_subset(text):
    """Flat ``key = "string"`` / ``key = true|false`` TOML subset."""
    out={}
    for lineno,raw in enumerate(text.splitlines(),1):
        line=raw.strip()
        if not line or line.startswith('#'): continue
        match=re.match(r'^([A-Za-z0-9_-]+)\s*=\s*(.+)$',line)
        if not match:
            _fail('line %d: expected key = value (flat keys only)'%lineno)
        key,value=match.group(1),match.group(2).strip()
        if key in out:
            _fail('line %d: duplicate key %r'%(lineno,key))
        # Strip a trailing comment outside quotes.
        if value[:1] in ('"',"'"):
            quote=value[0]; end=value.find(quote,1)
            if end<0:
                _fail('line %d: unterminated string'%lineno)
            rest=value[end+1:].strip()
            if rest and not rest.startswith('#'):
                _fail('line %d: trailing characters after value'%lineno)
            inner=value[1:end]
            if quote=='"' and '\\' in inner:
                try:
                    inner=inner.encode('utf-8').decode('unicode_escape')
                except UnicodeDecodeError:
                    _fail('line %d: bad string escape'%lineno)
            out[key]=inner
        else:
            value=value.split('#',1)[0].strip()
            if value=='true': out[key]=True
            elif value=='false': out[key]=False
            elif re.fullmatch(r'[0-9][0-9_]*',value):
                out[key]=int(value.replace('_',''))
            else:
                _fail('line %d: only string, boolean and integer '
                      'values are supported'%lineno)
    return out

def parse_config_text(text):
    """Parse and strictly validate config text; return a dict."""
    try:
        import tomllib
    except ModuleNotFoundError:
        doc=_parse_toml_subset(text)
    else:
        try:
            doc=tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            _fail('not valid TOML: %s'%exc)
    if not isinstance(doc,dict):
        _fail('expected a flat table of keys')
    unknown=set(doc)-set(CONFIG_KEYS)
    if unknown:
        _fail('unknown key(s): %s (allowed: %s)'
              %(', '.join(sorted(unknown)),', '.join(CONFIG_KEYS)))
    config={}
    for key in _STRING_KEYS:
        if key not in doc: continue
        value=doc[key]
        if not isinstance(value,str) or not value.strip():
            _fail('%s must be a non-empty string'%key)
        config[key]=value.strip()
    if 'fail_on' in config and config['fail_on'] not in ORDER:
        _fail('fail_on must be one of %s'%(', '.join(ORDER)))
    for key in _BOOL_KEYS:
        if key not in doc: continue
        if not isinstance(doc[key],bool):
            _fail('%s must be true or false'%key)
        config[key]=doc[key]
    for key,cap in _INT_KEYS.items():
        if key not in doc: continue
        value=doc[key]
        if isinstance(value,bool) or not isinstance(value,int) \
                or not 1<=value<=cap:
            _fail('%s must be an integer between 1 and %d'%(key,cap))
        config[key]=value
    return config

def load_config(path):
    """Read (size-capped) and validate a config file."""
    with open(path,'rb') as fh:
        data=fh.read(MAX_CONFIG_BYTES+1)
    if len(data)>MAX_CONFIG_BYTES:
        _fail('file exceeds %d bytes'%MAX_CONFIG_BYTES)
    try:
        text=data.decode('utf-8')
    except UnicodeDecodeError as exc:
        _fail('not valid UTF-8: %s'%exc)
    return parse_config_text(text)
