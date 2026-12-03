import copy
import unittest
import sys
sys.dont_write_bytecode = True
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

import prepare_report as p
import tracking_state as s


class DirectEditingTests(unittest.TestCase):
    def setUp(self):
        self.records=[dict(DeviceId='one',DeviceName='host-one',KEVCount=2,OverdueKEVs=1,
                           KEVs='["CVE-1","CVE-2"]',OverdueCves='["CVE-1"]',ExposureLevel='High',OSPlatform='Windows11'),
                      dict(DeviceId='two',DeviceName='host-two',KEVCount=1,OverdueKEVs=1,
                           KEVs='["CVE-3"]',OverdueCves='["CVE-3"]',ExposureLevel='Medium',OSPlatform='macOS')]
        tracking=[]
        for d in self.records:
            t=dict.fromkeys(p.TRACK_HEADERS,'')
            t.update(DeviceId=d['DeviceId'],DeviceName=d['DeviceName'],RemediationStatus='Ticket open',
                     ServiceNowTickets='INC-'+d['DeviceId'],NeedsEscalation='No',Notes='original note',IdentityMatch='Verified DeviceId')
            tracking.append(t)
        self.payload=s.finalize_snapshot(dict(tracking=tracking,records=self.records,reportDate='2026-11-09'),[],captured='2026-11-09T20:00:00Z')
        self.register=self.payload['tracking']
        self.history=self.payload['history']
        self.guide={'Report date':'2026-11-09','Schema version':4,'Snapshot id':self.payload['snapshotId']}
        self.weekly=[]
        for d,t in zip(self.records,self.register):
            row=dict(Device=d['DeviceName'],DeviceId=d['DeviceId'],Exposure=d['ExposureLevel'],OS=d['OSPlatform'],**{'Overdue KEVs':d['OverdueKEVs'],'All KEVs':d['KEVCount']})
            row.update({column:t[field] for field,column in s.MANUAL_COLUMNS.items()})
            self.weekly.append(row)

    def collect(self,weekly=None,register=None,history=None,guide=None,formulas=None):
        return s.collect_saved_edits(register if register is not None else self.register,
            weekly if weekly is not None else self.weekly,self.records,
            history if history is not None else self.history,guide if guide is not None else self.guide,
            formulas,captured='2026-11-16T20:00:00Z')

    def test_sorted_report_edits_and_explicit_clears(self):
        weekly=copy.deepcopy(list(reversed(self.weekly)))
        edited=next(r for r in weekly if r['DeviceId']=='one')
        edited.update({'Remediation status':'In progress','ServiceNow tickets':'','Notes':'',
                       'Escalation':'Yes','Escalation reason':'Waiting for access','Last reviewed':'2026-11-15'})
        register,history,changes=self.collect(weekly)
        row=next(t for t in register if t['DeviceId']=='one')
        self.assertEqual(row['ServiceNowTickets'],'')
        self.assertEqual(row['Notes'],'')
        self.assertEqual(row['RemediationStatus'],'In progress')
        self.assertEqual(row['EscalationReason'],'Waiting for access')
        self.assertIsInstance(row['LastReviewed'],int)
        self.assertIn('Notes',changes['one'])
        self.assertEqual(next(h for h in history if h['Event']=='Generated' and h['DeviceId']=='one')['Notes'],'original note')
        self.assertEqual(next(h for h in history if h['Event']=='Saved edits')['Notes'],'')

    def test_deleted_report_row_is_not_a_deleted_record(self):
        register,_,changes=self.collect(self.weekly[1:])
        self.assertEqual(len(register),2)
        self.assertEqual(next(r for r in register if r['DeviceId']=='one')['Notes'],'original note')
        self.assertEqual(changes,{})

    def test_missing_device_and_reappearance_preserve_state_and_last_counts(self):
        register,history,_=self.collect()
        missing=s.finalize_snapshot(dict(tracking=register,records=self.records[1:],reportDate='2026-11-16'),history)
        absent=next(t for t in missing['tracking'] if t['DeviceId']=='one')
        self.assertFalse(absent['ObservedInExport'])
        self.assertEqual(absent['LastObservedReportDate'],'2026-11-09')
        self.assertEqual(absent['LastOverdueKEVs'],1)
        missing_history=next(h for h in missing['history'] if h['SnapshotId']==missing['snapshotId'] and h['DeviceId']=='one')
        self.assertEqual(missing_history['Overdue KEVs'],'')
        self.assertFalse(missing_history['Observed in export'])
        returned=s.finalize_snapshot(dict(tracking=missing['tracking'],records=self.records,reportDate='2026-11-23'),missing['history'])
        self.assertEqual(next(t for t in returned['tracking'] if t['DeviceId']=='one')['Notes'],'original note')
        self.assertEqual(len(returned['history']),6)

    def test_same_hostname_new_id_does_not_inherit_notes(self):
        new=copy.deepcopy(self.records[0]);new['DeviceId']='new-device'
        register=p.merge_tracking([new],copy.deepcopy(self.register))
        self.assertEqual(next(t for t in register if t['DeviceId']=='new-device')['Notes'],'')
        self.assertEqual(next(t for t in register if t['DeviceId']=='one')['Notes'],'original note')

    def test_conflicting_register_and_report_edits_fail(self):
        backing=copy.deepcopy(self.register);backing[0]['Notes']='backing edit'
        weekly=copy.deepcopy(self.weekly);weekly[0]['Notes']='different report edit'
        with self.assertRaisesRegex(ValueError,'Conflicting edits'):
            self.collect(weekly,backing)
        self.assertEqual(self.register[0]['Notes'],'original note')

    def test_backing_only_edit_is_retained_and_captured(self):
        backing=copy.deepcopy(self.register);backing[0]['Notes']='backing edit'
        result,history,_=self.collect(register=backing)
        self.assertEqual(result[0]['Notes'],'backing edit')
        self.assertEqual(history[-1]['Event'],'Saved edits')

    def test_duplicate_and_changed_device_id_fail(self):
        with self.assertRaisesRegex(ValueError,'Duplicate DeviceId in Weekly'):
            self.collect(self.weekly+[copy.deepcopy(self.weekly[0])])
        for value in ('unknown','',None,'two'):
            weekly=copy.deepcopy(self.weekly);weekly[0]['DeviceId']=value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError,'DeviceId'):
                self.collect(weekly)

    def test_imported_counts_and_names_are_ignored(self):
        for field,value in [('Overdue KEVs',0),('All KEVs',999),('Device','another-device'),('Exposure','Low')]:
            with self.subTest(field=field):
                weekly=copy.deepcopy(self.weekly);weekly[0][field]=value
                register,history,changes=self.collect(weekly)
                self.assertEqual(register,self.register)
                self.assertEqual(history,self.history)
                self.assertEqual(changes,{})

    def test_blank_defaults_and_zero_note_are_intentional_edits(self):
        weekly=copy.deepcopy(self.weekly)
        weekly[0].update({'Remediation status':'','Escalation':'','Identity match':'','Notes':0})
        result,_,_=self.collect(weekly)
        self.assertEqual(result[0]['RemediationStatus'],'—')
        self.assertEqual(result[0]['NeedsEscalation'],'No')
        self.assertEqual(result[0]['IdentityMatch'],'Unverified DeviceId')
        self.assertEqual(result[0]['Notes'],'0')

    def test_invalid_status_date_or_manual_formula_fails(self):
        for field,value in [('Remediation status','Done'),('Last reviewed','yesterday'),('Escalation','Maybe')]:
            with self.subTest(field=field):
                weekly=copy.deepcopy(self.weekly);weekly[0][field]=value
                with self.assertRaises(ValueError):
                    self.collect(weekly)
        with self.assertRaisesRegex(ValueError,'contains a formula'):
            self.collect(formulas={'one':{'Notes'}})

    def test_legacy_formula_caches_are_not_mistaken_for_edits(self):
        guide={'Report date':'2026-11-09'}
        weekly=copy.deepcopy(self.weekly);weekly[0]['ServiceNow tickets']=0
        result,history,_=self.collect(weekly,guide=guide,history=[],formulas={'one':{'ServiceNow tickets'}})
        self.assertEqual(result[0]['ServiceNowTickets'],'INC-one')
        self.assertEqual(history[0]['Event'],'Migrated baseline')

    def test_literal_legacy_report_edits_are_migrated(self):
        guide={'Report date':'2026-11-09'}
        weekly=copy.deepcopy(self.weekly);weekly[0]['Notes']='saved in an old report'
        result,history,_=self.collect(weekly,guide=guide,history=[])
        self.assertEqual(result[0]['Notes'],'saved in an old report')
        self.assertEqual(history[-1]['Event'],'Saved edits')

    def test_missing_or_duplicate_history_baseline_fails(self):
        for history in ([],self.history+[copy.deepcopy(self.history[0])]):
            with self.assertRaises(ValueError):
                self.collect(history=history)

    def test_history_keeps_actual_cve_sets_and_distinct_same_day_runs(self):
        second=s.finalize_snapshot(dict(tracking=copy.deepcopy(self.register),records=self.records,reportDate='2026-11-09'),self.history)
        self.assertNotEqual(second['snapshotId'],self.payload['snapshotId'])
        self.assertEqual(len(second['history']),4)
        self.assertEqual(second['history'][-2]['KEVs'],'["CVE-1","CVE-2"]')

    def test_asset_fields_follow_identity_survive_absence_and_archive_clears(self):
        weekly=copy.deepcopy(list(reversed(self.weekly)))
        row=next(r for r in weekly if r['DeviceId']=='one')
        row.update({'SFSU Tag':'0000123','AT Tag':'AT-0004','Serial No.':'0000ABC'})
        register,history,changes=self.collect(weekly)
        edited=next(t for t in register if t['DeviceId']=='one')
        self.assertEqual([edited[f] for f in s.ASSET_FIELDS],['0000123','AT-0004','0000ABC'])
        self.assertTrue(set(s.ASSET_FIELDS).issubset(changes['one']))
        self.assertEqual(history[-1]['SFSU Tag'],'0000123')
        missing=s.finalize_snapshot(dict(tracking=register,records=self.records[1:],reportDate='2026-11-16'),history)
        self.assertEqual(missing['history'][-2]['Serial No.'],'0000ABC')
        returned=s.finalize_snapshot(dict(tracking=missing['tracking'],records=self.records,reportDate='2026-11-23'),missing['history'])
        guide={'Report date':'2026-11-23','Schema version':4,'Snapshot id':returned['snapshotId']}
        row.update({'SFSU Tag':'','AT Tag':'','Serial No.':''})
        cleared,history,changes=self.collect(weekly,returned['tracking'],returned['history'],guide)
        self.assertEqual([next(t for t in cleared if t['DeviceId']=='one')[f] for f in s.ASSET_FIELDS],['','',''])
        self.assertEqual(history[-1]['Serial No.'],'')
        self.assertIn('0000ABC',[h['Serial No.'] for h in history])

    def test_old_schema_defaults_missing_assets_and_normalizes_unspecified(self):
        register=copy.deepcopy(self.register)
        weekly=copy.deepcopy(self.weekly)
        history=copy.deepcopy(self.history)
        for t in register:
            t['RemediationStatus']='Unspecified'
            for f in s.ASSET_FIELDS: t.pop(f)
        for r in weekly:
            r['Remediation status']='Unspecified'
            for f in s.ASSET_FIELDS: r.pop(s.MANUAL_COLUMNS[f])
        for h in history:
            h['Status']='Unspecified'
            for f in s.ASSET_FIELDS: h.pop(s.HISTORY_MANUAL[f])
        guide=dict(self.guide,**{'Schema version':2})
        result,_,changes=self.collect(weekly,register,history,guide)
        self.assertEqual(changes,{})
        self.assertTrue(all(t['RemediationStatus']=='—' for t in result))
        self.assertTrue(all(t[f]=='' for t in result for f in s.ASSET_FIELDS))
        for v in ('',None,'Unspecified','—'):
            self.assertEqual(s.normalize_manual('RemediationStatus',v),'—')

    def test_assets_are_not_inferred_or_transferred_by_hostname(self):
        register=copy.deepcopy(self.register)
        register[0].update(SFSUTag='00123',ATTag='AT-5',SerialNo='SN-6')
        new=dict(self.records[0],DeviceId='new-device',SFSUTag='external',ATTag='external',SerialNo='external')
        result=p.merge_tracking([new],register)
        self.assertTrue(all(next(t for t in result if t['DeviceId']=='new-device')[f]=='' for f in s.ASSET_FIELDS))
        self.assertEqual(next(t for t in result if t['DeviceId']=='one')['SFSUTag'],'00123')

    def test_asset_conflicts_and_formulas_are_rejected(self):
        for f in s.ASSET_FIELDS:
            column=s.MANUAL_COLUMNS[f]
            weekly=copy.deepcopy(self.weekly);weekly[0][column]='00123'
            register=copy.deepcopy(self.register);register[0][f]='different'
            with self.assertRaisesRegex(ValueError,'Conflicting edits'):
                self.collect(weekly,register)
            with self.assertRaisesRegex(ValueError,'contains a formula'):
                self.collect(formulas={'one':{column}})

    def test_new_returning_and_continuing_weekly_devices(self):
        previous_records=copy.deepcopy(self.records)
        previous_records[1].update(OverdueKEVs=0,OverdueCves='[]')
        current=[dict(d) for d in self.records]+[dict(self.records[0],DeviceId='new-device')]
        with patch.object(p,'read_export',return_value=current), patch.object(p,'read_xlsx',return_value={'Weekly report':[]}), \
             patch.object(p,'table_records',return_value=[self.weekly[0]]), \
             patch.object(p,'load_saved_state',return_value=(copy.deepcopy(self.register),previous_records,self.guide,[],{})):
            result=p.prepare('synthetic.csv','2026-11-16','previous.xlsx')
        appearances={r['device']['DeviceId']:r['appearance'] for r in result['report']}
        self.assertEqual(appearances,{'one':'','two':'Returning','new-device':'New'})
        self.assertEqual(next(r for r in result['report'] if r['device']['DeviceId']=='two')['previous'],0)
        self.assertEqual(next(h for h in result['history'] if h['DeviceId']=='two')['Weekly appearance'],'Returning')
        # A device absent from the entire previous export is also returning.
        with patch.object(p,'read_export',return_value=current), patch.object(p,'read_xlsx',return_value={'Weekly report':[]}), \
             patch.object(p,'table_records',return_value=[self.weekly[0]]), \
             patch.object(p,'load_saved_state',return_value=(copy.deepcopy(self.register),previous_records[:1],self.guide,[],{})):
            returned=p.prepare('synthetic.csv','2026-11-16','previous.xlsx')
        self.assertEqual(next(r for r in returned['report'] if r['device']['DeviceId']=='two')['appearance'],'Returning')

    def test_schema_three_history_and_manual_edits_migrate_without_invented_counts(self):
        register=copy.deepcopy(self.register)
        history=copy.deepcopy(self.history)
        for row in register:
            for field in s.VULNERABILITY_COLUMNS:
                row.pop('Last'+field)
        for row in history:
            for column in s.VULNERABILITY_COLUMNS.values():
                row.pop(column)
        weekly=copy.deepcopy(self.weekly)
        weekly[0]['Notes']='Saved in a schema 3 report'
        guide=dict(self.guide, **{'Schema version':3})
        result, migrated, changes=self.collect(weekly,register,history,guide)
        self.assertEqual(result[0]['Notes'],'Saved in a schema 3 report')
        self.assertEqual(changes, {'one':['Notes']})
        self.assertEqual(migrated[:len(history)],history)
        self.assertTrue(all(result[0]['Last'+f]=='' for f in s.VULNERABILITY_COLUMNS))
        self.assertTrue(all(migrated[-1][c]=='' for c in s.VULNERABILITY_COLUMNS.values()))

    def test_vulnerability_snapshots_do_not_backfill_absent_or_older_observations(self):
        records=copy.deepcopy(self.records)
        records[0].update(DiscoveredVulnerabilities=8,CriticalVulnerabilities=2,HighVulnerabilities=3)
        snapshot=s.finalize_snapshot(dict(tracking=self.register,records=records,reportDate='2026-11-16'),self.history)
        self.assertEqual(snapshot['history'][:len(self.history)],self.history)
        current=next(h for h in snapshot['history'] if h['SnapshotId']==snapshot['snapshotId'] and h['DeviceId']=='one')
        self.assertEqual([current[c] for c in s.VULNERABILITY_COLUMNS.values()],[8,2,3])
        missing=s.finalize_snapshot(dict(tracking=snapshot['tracking'],records=records[1:],reportDate='2026-11-23'),snapshot['history'])
        absent=next(h for h in missing['history'] if h['SnapshotId']==missing['snapshotId'] and h['DeviceId']=='one')
        self.assertTrue(all(absent[c]=='' for c in s.VULNERABILITY_COLUMNS.values()))
        self.assertEqual(next(t for t in missing['tracking'] if t['DeviceId']=='one')['LastDiscoveredVulnerabilities'],8)

    def test_vulnerability_count_edits_are_ignored(self):
        for field,column in s.VULNERABILITY_COLUMNS.items():
            with self.subTest(field=field):
                weekly=copy.deepcopy(self.weekly)
                weekly[0][column]=999
                register,history,changes=self.collect(weekly)
                self.assertEqual(register,self.register)
                self.assertEqual(history,self.history)
                self.assertEqual(changes,{})

    def test_removed_weekly_fields_are_retained_across_new_layout_refreshes(self):
        weekly=copy.deepcopy(self.weekly)
        weekly[0].update({'Escalation reason':'Saved legacy reason','Last reviewed':'2026-11-08',
                          'Identity match':'Verified DeviceId'})
        register,history,_=self.collect(weekly)
        snapshot=s.finalize_snapshot(dict(tracking=register,records=self.records,reportDate='2026-11-16'),history)
        register,history=snapshot['tracking'],snapshot['history']
        original_history=copy.deepcopy(history)
        expected={f:register[0][f] for f in ('EscalationReason','LastReviewed','IdentityMatch')}
        for row in weekly:
            for column in ('Escalation reason','Last reviewed','Identity match'):
                row.pop(column)
        for version in (2,3,4,5,6):
            with self.subTest(version=version):
                guide={'Report date':'2026-11-16','Schema version':version,'Snapshot id':snapshot['snapshotId']}
                retained,saved,changes=self.collect(weekly,register,history,guide)
                self.assertEqual({f:retained[0][f] for f in expected},expected)
                self.assertEqual(changes,{})
                self.assertEqual(saved,original_history)

    def test_previous_vulnerabilities_use_only_the_selected_previous_export(self):
        prior=copy.deepcopy(self.records)
        prior[0].update(DiscoveredVulnerabilities=0,CriticalVulnerabilities=0,HighVulnerabilities=0)
        # A stale register count must not become the previous report observation.
        register=copy.deepcopy(self.register)
        register[1]['LastDiscoveredVulnerabilities']=999
        current=[dict(d,DiscoveredVulnerabilities=12,CriticalVulnerabilities=3,HighVulnerabilities=4)
                 for d in self.records]
        current.append(dict(current[0],DeviceId='same-host-new-id'))
        for previous_records,expected in [(prior,{'one':0,'two':None,'same-host-new-id':None}),
                                          (prior[:1],{'one':0,'two':None,'same-host-new-id':None}),
                                          ([dict(prior[0],DiscoveredVulnerabilities='')],
                                           {'one':None,'two':None,'same-host-new-id':None})]:
            with self.subTest(expected=expected), patch.object(p,'read_export',return_value=current), \
                 patch.object(p,'read_xlsx',return_value={'Weekly report':[]}), \
                 patch.object(p,'table_records',return_value=self.weekly), \
                 patch.object(p,'load_saved_state',return_value=(copy.deepcopy(register),previous_records,self.guide,[],{})):
                result=p.prepare('source.csv','2026-11-23','old.xlsx')
            self.assertEqual({r['device']['DeviceId']:r['previousVulnerabilities'] for r in result['report']},expected)

    def test_imported_edits_and_formulas_do_not_mask_manual_edits(self):
        fields=['Device','OS','OS Build','OS Version / Build','Exposure','Recent users',
                'Overdue KEVs','All KEVs',*s.VULNERABILITY_COLUMNS.values(),
                'Previous overdue','Previous vulnerabilities','KEV Change','Vulnerability change']
        for value in ('wrong','',999,'#VALUE!'):
            weekly=copy.deepcopy(self.weekly)
            weekly[0].update(dict.fromkeys(fields,value))
            weekly[0].update({'Notes':'saved note','ServiceNow tickets':''})
            register,history,changes=self.collect(weekly,formulas={'one':set(fields)})
            self.assertEqual(register[0]['Notes'],'saved note')
            self.assertEqual(register[0]['ServiceNowTickets'],'')
            self.assertEqual(changes,{'one':['ServiceNowTickets','Notes']})
            self.assertEqual(history[:len(self.history)],self.history)
            self.assertEqual(history[-1]['Overdue KEVs'],self.records[0]['OverdueKEVs'])

    def test_refresh_rebuilds_imported_values_from_export_for_old_and_new_reports(self):
        def table(rows):
            headers=dict(zip(('A','B','C','D','E','F','G','H','I','J','K','L','M','N','O',
                              'P','Q','R','S','T','U','V','W','X','Y','Z','AA','AB','AC',
                              'AD','AE','AF','AG','AH','AI','AJ','AK','AL'),rows[0]))
            return [{'row':8,'values':headers}]+[
                {'row':i,'values':{col:row.get(key,'') for col,key in headers.items()}}
                for i,row in enumerate(rows,9)]
        prior=[dict(r,OSBuild='1',OSVersion='15.3',DiscoveredVulnerabilities=8,
                    CriticalVulnerabilities=2,HighVulnerabilities=3) for r in self.records]
        current=[dict(r,OSBuild='8',OSVersion='15.7.8',OverdueKEVs=0,
                      DiscoveredVulnerabilities=10,CriticalVulnerabilities=2,HighVulnerabilities=3)
                 for r in self.records]
        for version in (2,3,4,5,6):
            weekly=copy.deepcopy(self.weekly)
            weekly[1].update({'Notes':'retain Mac note','ServiceNow tickets':'',
                              'OS Build' if version<6 else 'OS Version / Build':'edited',
                              'Device':'wrong name','OS':'wrong platform','Overdue KEVs':999,
                              'Discovered vulnerabilities':999,'Previous vulnerabilities':999})
            guide=dict(self.guide,**{'Schema version':version})
            book={'Tracking':table(self.register),'Defender import':table(prior),
                  'Weekly report':table(weekly),'History':table(self.history),
                  'Guide':table([{'Item':k,'Details':v} for k,v in guide.items()])}
            with self.subTest(version=version), patch.object(p,'read_export',return_value=current), \
                 patch.object(p,'read_xlsx',return_value=book):
                result=p.prepare('fresh.csv','2026-11-16','saved.xlsx')
            mac=next(r for r in result['report'] if r['device']['DeviceId']=='two')
            self.assertEqual(mac['osBuild'],'15.7.8')
            self.assertEqual(mac['device'],current[1])
            self.assertEqual(mac['previous'],1)
            self.assertEqual(mac['previousVulnerabilities'],8)
            manual=next(t for t in result['tracking'] if t['DeviceId']=='two')
            self.assertEqual(manual['Notes'],'retain Mac note')
            self.assertEqual(manual['ServiceNowTickets'],'')

    def test_legacy_os_history_is_preserved_without_backfilling_versions(self):
        history=copy.deepcopy(self.history)
        for row in history:
            row.pop('OS Version / Build')
            row['OS Build']='8' if row['DeviceId']=='two' else '22631.0042'
        original=copy.deepcopy(history)
        records=[dict(r,OSVersion='15.7.9',OSBuild='9') for r in self.records]
        result=s.finalize_snapshot(dict(tracking=self.register,records=records,
                                       reportDate='2026-11-16'),history)
        self.assertEqual(history,original)
        self.assertEqual(result['history'][:len(history)],original)
        self.assertIn('OS Build',result['historyHeaders'])
        self.assertIn('OS Version / Build',result['historyHeaders'])
        mac=next(h for h in result['history'][len(history):] if h['DeviceId']=='two')
        self.assertEqual(mac['OS Version / Build'],'15.7.9')
        self.assertNotIn('OS Build',mac)

    def test_reformat_preserves_comparison_period_and_legacy_unknowns(self):
        records=[dict(d,DiscoveredVulnerabilities=12,CriticalVulnerabilities=3,HighVulnerabilities=4)
                 for d in self.records]
        guide=dict(self.guide,**{'Defender source':'source.csv','Previous report date':'2026-11-02'})
        for old_header,previous,expected in [('Change',None,None),('KEV Change',0,0),('KEV Change',20,20)]:
            weekly=copy.deepcopy(self.weekly)
            for row in weekly:
                row.update({'Previous overdue':0,old_header:1})
                if previous is not None:
                    row['Previous vulnerabilities']=previous
            book={'Guide':[], 'Defender import':[], 'Weekly report':[], 'Review':[]}
            with self.subTest(previous=previous), patch.object(p,'read_xlsx',return_value=book), \
                 patch.object(p,'load_saved_state',return_value=(copy.deepcopy(self.register),records,guide,self.history,{})), \
                 patch.object(p,'table_records',side_effect=lambda rows,header:
                              records if header=='DeviceId' else weekly if header=='Device' else []):
                result=p.prepare_existing_report('old.xlsx')
            self.assertEqual(result['previousDate'],'2026-11-02')
            self.assertTrue(all(r['previous']==0 for r in result['report']))
            self.assertTrue(all(r['previousVulnerabilities']==expected for r in result['report']))
            self.assertEqual(result['history'][:len(self.history)],self.history)


if __name__=='__main__':
    unittest.main(verbosity=2)
