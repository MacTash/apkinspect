"""Report evidence for compatible packer families without decrypting them."""
import json

from .blind import _archive_info, is_final_apk
from .profiles import BUILTIN_PROFILES


def identify(apk: str) -> dict:
    infos = _archive_info(apk)
    names = set(infos)
    matches = []
    for profile in BUILTIN_PROFILES:
        evidence = []
        if profile.asset and profile.asset in names:
            evidence = [profile.asset]
        elif profile.required_assets and set(profile.required_assets) <= names:
            evidence = list(profile.required_assets)
        # Generic extensions and a normal manifest do not identify a packer.
        if evidence:
            matches.append({'profile': profile.name, 'evidence': evidence,
                            'confidence': 'asset-name', 'verified': False})
    return {'complete_apk': is_final_apk(apk), 'profiles': matches,
            'entries': len(infos),
            'nested_apks': sorted(name for name in names if name.lower().endswith('.apk'))}


def register(sub):
    parser = sub.add_parser('identify', help='identify likely packer families from APK evidence')
    parser.add_argument('apk', help='APK or carrier ZIP')
    parser.add_argument('--json', action='store_true', dest='as_json')
    parser.set_defaults(func=run)


def run(args) -> int:
    report = identify(args.apk)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print('complete APK: %s' % ('yes' if report['complete_apk'] else 'no'))
        for match in report['profiles']:
            print('%s: candidate from %s' % (match['profile'], ', '.join(match['evidence'])))
        if not report['profiles']:
            print('no family-specific asset names found')
        print('nested APKs: %d' % len(report['nested_apks']))
    return 0
