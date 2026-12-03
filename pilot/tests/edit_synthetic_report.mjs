// Saved manual edits for the portable refresh regression; synthetic devices only.
import { FileBlob, SpreadsheetFile } from '@oai/artifact-tool';
import assert from 'node:assert/strict';
const [input,output,mode]=process.argv.slice(2);
const wb=await SpreadsheetFile.importXlsx(await FileBlob.load(input));
const sheet=wb.worksheets.getItem('Weekly report');
let rows=sheet.getUsedRange().values, headers=rows[7];
if (mode==='check-formulas') {
  const current=sheet.getCell(8,headers.indexOf('Discovered vulnerabilities'));
  const previous=sheet.getCell(8,headers.indexOf('Previous vulnerabilities'));
  const change=sheet.getCell(8,headers.indexOf('Vulnerability change'));
  for (const [now,before,expected] of [[12,8,4],[4,8,-4],[0,8,-8],[8,0,8],[0,0,0],[null,8,''],[8,null,''],[null,null,'']]) {
    current.values=[[now]]; previous.values=[[before]]; wb.recalculate();
    assert.equal(change.values[0][0],expected,`Vulnerability change for ${now} minus ${before}`);
  }
  console.log('Vulnerability formulas recalculate for increases, decreases, zero and missing observations.');
  process.exit(0);
}
if (mode==='legacy-set') {
  // Recreate the schema 4 surface, including its original Change heading.
  const legacyHeaders=['Device','Overdue KEVs','Previous overdue','Change','All KEVs','Discovered vulnerabilities','Critical vulnerabilities','High vulnerabilities','Recent users','Remediation status','ServiceNow tickets','Escalation','Escalation reason','Circumstances','Notes','Last reviewed','Review','Exposure','OS','Identity match','SFSU Tag','AT Tag','Serial No.','DeviceId'];
  const legacyRows=rows.slice(8).filter(row=>row[headers.indexOf('DeviceId')]).map(row=>legacyHeaders.map(name=>
    name==='Identity match' ? 'DeviceId from export' : headers.includes(name==='Change'?'KEV Change':name) ? row[headers.indexOf(name==='Change'?'KEV Change':name)] : null));
  for (const table of [...sheet.tables.items]) table.delete();
  sheet.getUsedRange().clear({applyTo:'all'});
  sheet.getRange('A8:X8').values=[legacyHeaders];
  sheet.getRange(`A9:X${8+legacyRows.length}`).values=legacyRows;
  sheet.tables.add(`A8:X${8+legacyRows.length}`,true,'WeeklyReport');
  const guide=wb.worksheets.getItem('Guide'), guideRows=guide.getUsedRange().values;
  const versionRow=guideRows.findIndex(row=>row[0]==='Schema version');
  guide.getCell(versionRow,1).values=[[4]];
  rows=sheet.getUsedRange().values; headers=rows[7];
}
if (mode==='legacy-import-edits') {
  // Recreate a schema 5 workbook with the old OS heading and patch-only history.
  const osColumn=headers.indexOf('OS Version / Build');
  sheet.getCell(7,osColumn).values=[['OS Build']];
  const history=wb.worksheets.getItem('History'), historyRows=history.getUsedRange().values;
  const historyOS=historyRows[7].indexOf('OS Version / Build');
  const historyId=historyRows[7].indexOf('DeviceId');
  history.getCell(7,historyOS).values=[['OS Build']];
  for (let i=8;i<historyRows.length;i++) {
    if (historyRows[i][historyId]==='zero' && historyRows[i][historyOS]) history.getCell(i,historyOS).values=[['1']];
  }
  const guide=wb.worksheets.getItem('Guide');
  const versionRow=guide.getUsedRange().values.findIndex(row=>row[0]==='Schema version');
  guide.getCell(versionRow,1).values=[[5]];
  rows=sheet.getUsedRange().values; headers=rows[7];
}
for (let i=8;i<rows.length;i++) {
  const id=rows[i][headers.indexOf('DeviceId')];
  if (!['steady','zero','absent'].includes(id)) continue;
  const set=(name,value)=>{sheet.getCell(i,headers.indexOf(name)).values=[[value]];};
  if (mode==='legacy-import-edits') {
    if (id==='steady') {
      for (const name of ['Device','OS','OS Build','Exposure','Recent users','Overdue KEVs',
                          'All KEVs','Discovered vulnerabilities','Critical vulnerabilities',
                          'High vulnerabilities','Previous overdue','Previous vulnerabilities']) set(name,'wrong');
      sheet.getCell(i,headers.indexOf('OS Build')).formulas=[['=999']];
      set('Notes','Manual note survives imported edits'); set('ServiceNow tickets','');
    }
  } else if (mode==='clear') {
    if (id==='steady') {
      set('SFSU Tag',''); set('Remediation status','');
    }
  } else {
    set('SFSU Tag','000123'); set('AT Tag','AT-'+id); set('Serial No.','0000'+id);
    if (id==='steady') {
      set('Remediation status','Ticket open'); set('ServiceNow tickets','INC000123');
      set('Escalation','Yes');
      if (headers.includes('Escalation reason')) {
        set('Escalation reason','Synthetic maintenance window');
        set('Last reviewed','2026-11-01'); set('Identity match','Verified DeviceId');
      }
    }
  }
}
wb.recalculate();
await (await SpreadsheetFile.exportXlsx(wb)).save(output);
