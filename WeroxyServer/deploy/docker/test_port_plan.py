import pathlib
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, Mock

import port_plan


class PortPlanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = pathlib.Path(self.tmp.name) / 'weroxy.db'
        with sqlite3.connect(self.db) as db:
            db.execute('CREATE TABLE port_settings(id INTEGER PRIMARY KEY, forward_first INTEGER, forward_last INTEGER, data_first INTEGER, data_last INTEGER, bind_host TEXT)')
            db.execute("INSERT INTO port_settings VALUES(1,40000,40002,40100,40102,'0.0.0.0')")
        self.overrides = patch.dict('os.environ', {'WERXY_LEGACY_HOST_PORT': '40200', 'WERXY_CONTROL_HOST_PORT': '40201', 'WERXY_WEB_HOST_PORT': '40202'})
        self.overrides.start()
        self.addCleanup(self.overrides.stop)

    def test_pool_collision_is_skipped_and_published_plan_matches(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 40001))
            value = port_plan.plan(self.db, '127.0.0.1')
        self.assertEqual(value['unavailable_forward'], [40001])
        self.assertEqual(value['unavailable_data'], [])
        self.assertNotIn((40001, 40001), value['ports'])
        self.assertIn((40000, 40000), value['ports'])
        publication = pathlib.Path(self.tmp.name) / 'publication.compose.yaml'
        port_plan.write_plan(value, pathlib.Path(self.tmp.name), publication)
        self.assertNotIn('40001:40001', publication.read_text())

    def test_required_entry_collision_rejects_all_publication(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 40201))
            with self.assertRaisesRegex(RuntimeError, 'required host TCP port 40201 is occupied'):
                port_plan.plan(self.db, '127.0.0.1')

    def test_time_wait_allows_restart_but_reusable_live_listener_is_rejected(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0));port=listener.getsockname()[1];listener.listen()
            self.assertFalse(port_plan.host_port_free('127.0.0.1',port))
            with socket.create_connection(('127.0.0.1',port)) as client:
                accepted,_=listener.accept()
                accepted.close() # Active close puts the server endpoint in TIME_WAIT.
                self.assertEqual(client.recv(1),b'')
        self.assertTrue(port_plan.host_port_free('127.0.0.1',port))



class OptionalFirewallTest(unittest.TestCase):
    def test_missing_manager_skips_all_firewall_work(self):
        with patch('port_plan.shutil.which',return_value=None), patch('port_plan.subprocess.run') as run, patch('port_plan.pathlib.Path.read_text',side_effect=AssertionError('OS inspection must not block skipping')):
            self.assertFalse(port_plan.check_firewall())
            self.assertEqual(port_plan.open_firewall({'ports':[(40000,40000)]}),[])
            port_plan.close_firewall([])
            run.assert_not_called()

    def test_installed_inactive_manager_is_not_silently_skipped(self):
        with patch('port_plan.shutil.which',return_value='/usr/sbin/ufw'), patch('port_plan.pathlib.Path.read_text',return_value='ID=debian'), patch('port_plan.subprocess.run',return_value=Mock(stdout='Status: inactive')):
            with self.assertRaisesRegex(RuntimeError,'must be active'):
                port_plan.open_firewall({'ports':[(40000,40000)]})

    def test_installed_active_manager_still_applies_rules(self):
        with patch('port_plan.shutil.which',return_value='/usr/sbin/ufw'), patch('port_plan.pathlib.Path.read_text',return_value='ID=debian'), patch('port_plan.subprocess.run',side_effect=[Mock(stdout='Status: active'),Mock(stdout='Rule added'),Mock(stdout='Status: active\n40000/tcp')]) as run:
            self.assertEqual(port_plan.open_firewall({'ports':[(40000,40000)]}),['40000'])
            self.assertEqual(run.call_args_list[1].args[0],['ufw','allow','40000/tcp','comment','Weroxy'])

if __name__ == '__main__':
    unittest.main()


class PreservedPublicationTest(unittest.TestCase):
    def test_custom_entries_and_excluded_pool_ports_are_retained_without_scanning(self):
        publication={'host_ip':'127.0.0.1','ports':[[14900,4900],[19999,29999],[19415,9415],[40000,40000],[40100,40100]]}
        with patch('port_plan.configured_pool',return_value=(40000,40002,40100,40102,'0.0.0.0')),patch('port_plan.host_port_free') as probe:
            result=port_plan.preserved_plan(pathlib.Path('unused'),publication)
        probe.assert_not_called()
        self.assertEqual(set(result['ports']),{tuple(p) for p in publication['ports']})
        self.assertEqual(result['host_ip'],'127.0.0.1')
        self.assertEqual(result['unavailable_forward'],[40001,40002])
        self.assertEqual(result['unavailable_data'],[40101,40102])

    def test_ambiguous_or_out_of_pool_bindings_are_rejected(self):
        base=[[14900,4900],[19999,29999],[19415,9415]]
        for extra in [[[14900,40000]],[[50000,50000]],[[40000,40001]],[[40000]]]:
            with self.subTest(extra=extra),patch('port_plan.configured_pool',return_value=(40000,40002,40100,40102,'0.0.0.0')):
                with self.assertRaises(RuntimeError):port_plan.preserved_plan(pathlib.Path('unused'),{'host_ip':'127.0.0.1','ports':base+extra})


class SnapshotPublicationTest(unittest.TestCase):
    def test_atomic_publication_preserves_old_inode_and_cleans_failed_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / 'host-port-plan.json'
            path.write_bytes(b'previous')
            previous = path.open('rb')
            self.addCleanup(previous.close)
            port_plan.write_publication(path, b'updated')
            self.assertEqual(previous.read(), b'previous')
            self.assertEqual(path.read_bytes(), b'updated')
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            for call in ('fsync', 'fchmod', 'replace'):
                with self.subTest(call=call), patch('port_plan.os.' + call, side_effect=OSError):
                    with self.assertRaises(OSError):
                        port_plan.write_publication(path, b'incomplete')
                    self.assertEqual(path.read_bytes(), b'updated')
                    self.assertEqual(list(root.iterdir()), [path])

    def test_refresh_accepts_two_full_pools(self):
        import json
        import runpy
        import sys
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            pools = list(range(31000, 32024)) + list(range(33000, 34024))
            ports = [4900, 9415, 29999] + pools
            metadata = {f'{p}/tcp': [{'HostIp': '0.0.0.0', 'HostPort': str(p)}] for p in ports}
            inspect = json.dumps([{'Id': 'container', 'NetworkSettings': {'Ports': metadata}}])
            with patch.object(sys, 'argv', ['refresh', '--container', 'container', '--data-dir', directory]), patch('subprocess.check_output', return_value=inspect):
                runpy.run_path(str(pathlib.Path(port_plan.__file__).with_name('refresh-publication.py')))
            body = port_plan.read_publication(root / 'deployment-publication.json')
            self.assertEqual(len(json.loads(body)['ports']), 2051)

    def test_ingress_probes_enabled_and_legacy_forwards(self):
        import json
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            ports = [4900, 9415, 29999, 31000, 31002, 31100]
            with sqlite3.connect(root / 'weroxy.db') as db:
                db.executescript("""
                    CREATE TABLE weroxy_forwards(listen,enabled);
                    CREATE TABLE legacy_forwards(listen);
                    CREATE TABLE data_assignments(port,state);
                    INSERT INTO weroxy_forwards VALUES('0.0.0.0:31000',1),('0.0.0.0:31001',0);
                    INSERT INTO legacy_forwards VALUES('0.0.0.0:31002');
                    INSERT INTO data_assignments VALUES(31100,'serving');
                """)
            plan = {'host_ip':'127.0.0.1', 'ports':[(p,p) for p in ports]}
            actual = [{'host_ip':plan['host_ip'], 'host_port':p, 'container_port':p} for p in ports]
            (root / 'deployment-publication.json').write_text(json.dumps({'ports':actual}))
            with patch('port_plan.socket.create_connection', return_value=MagicMock()) as connect:
                port_plan.verify_ingress(plan, root)
            self.assertEqual({c.args[0][1] for c in connect.call_args_list}, set(ports))

    def test_publication_only_replaces_the_named_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            original = root / 'previous'
            original.write_bytes(b'keep')
            path = root / 'host-port-plan.json'
            path.symlink_to(original)
            with self.assertRaises(OSError):
                port_plan.read_publication(path)
            port_plan.write_publication(path, b'new')
            self.assertFalse(path.is_symlink())
            self.assertEqual(original.read_bytes(), b'keep')
            self.assertEqual(port_plan.read_publication(path), b'new')
