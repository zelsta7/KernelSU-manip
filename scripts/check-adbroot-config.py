#!/usr/bin/env python3
"""Check ADB-root integration and optional rooted kernel configuration files."""
import argparse
from pathlib import Path
import re


def check(kernel, configs):
    kconfig = (kernel / 'Kconfig').read_text()
    option = re.search(r'^config KSU_FEATURE_ADBROOT\n(.*?)(?=^config |\Z)',
                       kconfig, re.M | re.S)
    assert option and re.search(r'^\s*default y$', option[1], re.M)
    source = (kernel / 'feature/adb_root.c').read_text()
    assert 'static bool ksu_adb_root __read_mostly = false;' in source
    assert '.feature_id = KSU_FEATURE_ADB_ROOT,' in source
    assert 'ksu_register_feature_handler(&ksu_adb_root_handler)' in source
    init = (kernel / 'ksu.c').read_text()
    assert re.search(r'#ifdef CONFIG_KSU_FEATURE_ADBROOT\s+ksu_adb_root_init\(\);', init)
    for config in configs:
        text = config.read_text()
        assert re.search(r'^CONFIG_KSU=y$', text, re.M), str(config)
        assert re.search(r'^CONFIG_KSU_FEATURE_ADBROOT=y$', text, re.M), str(config)
        assert '# CONFIG_KSU_FEATURE_ADBROOT is not set' not in text, str(config)
        print(f'PASS: {config}')
    print('PASS: ADB root is compiled by default and remains runtime opt-in')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path,
                        default=Path(__file__).resolve().parents[1] / 'kernel')
    parser.add_argument('configs', nargs='*', type=Path)
    args = parser.parse_args()
    check(args.kernel, args.configs)
