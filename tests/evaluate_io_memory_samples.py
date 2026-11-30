#!/usr/bin/env python3
"""按实验/批次分组评估旧项目证据候选规则，不能充当本机探针实测成绩。"""
import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import re
import sys
import zipfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis.sample_diagnostics import features, predict
from audit_legacy_samples import read_member, decode


def metrics(pairs):
    c = Counter()
    for truth, prediction in pairs:
        if prediction is None:
            c['abstained'] += 1
        else:
            c[('TP' if truth else 'FP') if prediction else ('FN' if truth else 'TN')] += 1
    tp,fp,fn,tn = [c[k] for k in ['TP','FP','FN','TN']]
    n = tp+fp+fn+tn
    ratio = lambda a,b: a/b if b else None
    accuracy = ratio(tp+tn,n)
    ci = None
    if n:
        z=1.96; denominator=1+z*z/n
        middle=(accuracy+z*z/(2*n))/denominator
        half=z*((accuracy*(1-accuracy)/n+z*z/(4*n*n))**.5)/denominator
        ci=[max(0,middle-half),min(1,middle+half)]
    return {**{k:c[k] for k in ['TP','FP','FN','TN','abstained']}, 'evaluated': n,
            'coverage': ratio(n,len(pairs)), 'accuracy': accuracy,
            'accuracy_wilson95_approx': ci, 'precision':ratio(tp,tp+fp),
            'recall':ratio(tp,tp+fn),'f1':ratio(2*tp,2*tp+fp+fn),
            'false_positive_rate':ratio(fp,fp+tn),
            'conservative_accuracy_including_abstentions':ratio(tp+tn,len(pairs))}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('archive',type=Path)
    ap.add_argument('--output',type=Path,default=Path('output/io-memory-evaluation/report.json'))
    args=ap.parse_args()
    experiments=[]
    with zipfile.ZipFile(args.archive) as z:
        for name in sorted(z.namelist()):
            if not name.endswith('/case-audit.json') or '/tests/results/' not in name:
                continue
            a=decode(read_member(z,name)[0]);case=a.get('case_id','')
            if not case.startswith(('I-','M-')):
                continue
            prefix=name.rsplit('/',1)[0]+'/'
            module='io' if case.startswith('I-') else 'memory'
            raw_name=prefix+'cli-query/dataset/'+('io-raw-events.jsonl' if module=='io' else 'memory-raw.jsonl')
            e={'case':case,'source':name,'historical_status':a.get('status'), 'classification':a.get('classification')}
            try:
                raw,ref=read_member(z,raw_name)
                e['source_ref']=ref
                rows=[decode(line) for line in raw.splitlines() if line.strip()]
                e['features']=features(rows);e['raw_records']=len(rows)
                truth=decode(read_member(z,prefix+'ground-truth.json')[0])
                flags=truth.get('ground_truth_conditions',{})
                e['truth_conditions_valid']=not flags or all(v is True for v in flags.values())
                diag_name=prefix+'cli-query/dataset/'+module+'-diagnosis.jsonl'
                diags=[decode(l) for l in read_member(z,diag_name)[0].splitlines() if l.strip()]
                e['legacy_types']=sorted({d.get('anomaly_type') for d in diags})
                # evaluation同一批次跨用例归一组；validation-lab每次实验为一组。
                relative=prefix.split('/tests/results/',1)[1].split('/')
                e['group']='/'.join(relative[:2])
            except (KeyError,ValueError) as ex:
                e['error']=str(ex)
            experiments.append(e)
    # 完全相同的原始文件强制同组，避免复制数据跨集合。
    groups={}
    for e in experiments:
        if 'error' not in e:
            digest=e['source_ref']['sha256']
            groups.setdefault(digest,e['group'])
            e['group']=groups[digest]
            e['split']='test' if int(hashlib.sha256(e['group'].encode()).hexdigest()[:8],16)%3==0 else 'development'
    targets={'IO_JITTER':({'I-03'},{'I-02'},'IO_LATENCY_JITTER'),
             'MEM_PRESSURE':({'M-01'},{'M-08'},'MEMORY_PRESSURE'),
             'OOM_KILL':({'M-04'},{'M-01','M-08'},'MEMORY_OOM')}
    report={'scope':'external_archived_evidence_candidate_rules', 'current_live_probe_accuracy_assessed':False, 'test_split_seen_during_debug':True,
            'split_method':'sha256(batch_group) mod 3 = 0 test; frozen deterministic split',
            'limitation':'回顾性开发，部分历史样本已查看；此集合不是未来盲测。同机基线与本机实时评测尚未完成。',
            'experiments':experiments,'targets':{}}
    for target,(positives,negatives,legacy) in targets.items():
        selected=[e for e in experiments if 'error' not in e and e['case'] in positives|negatives and e['truth_conditions_valid']]
        development=[e for e in selected if e['split']=='development']
        testing=[e for e in selected if e['split']=='test']
        configs=[{'io_slow_count':slow,'rss_mib':rss,'sustain_s':seconds} for slow,rss,seconds in itertools.product([200,100,50],[512,256,128],[60,40,20])]
        def score(p):
            m=metrics([(e['case'] in positives,predict(e['features'],target,p)) for e in development])
            # 仅开发集选择，优先低误报，再比较F1；不访问测试集标签。
            return (m['f1'] if m['f1'] is not None else -1, -(m['FP']),m['coverage'] or 0)
        chosen=max(configs,key=score)
        result={'parameters':chosen,'development_runs':len(development),'test_runs':len(testing),
                'excluded_scope_or_truth':len(experiments)-len(selected)}
        for split,data in [('development',development),('test',testing)]:
            result[split]=metrics([(e['case'] in positives,predict(e['features'],target,chosen)) for e in data])
            result[split+'_legacy_project']=metrics([(e['case'] in positives,legacy in e['legacy_types']) for e in data])
        grouped_predictions=[]
        for group in sorted({e['group'] for e in selected}):
            train=[e for e in selected if e['group'] != group]
            held=[e for e in selected if e['group'] == group]
            def fold_score(p):
                m=metrics([(e['case'] in positives,predict(e['features'],target,p)) for e in train])
                return (m['f1'] if m['f1'] is not None else -1,-m['FP'])
            frozen=max(configs,key=fold_score)
            for e in held:
                grouped_predictions.append({'source':e['source'],'group':group,
                    'truth':e['case'] in positives,'prediction':predict(e['features'],target,frozen),
                    'parameters':frozen})
        result['leave_one_batch_out']=metrics([(e['truth'],e['prediction']) for e in grouped_predictions])
        result['leave_one_batch_out_predictions']=grouped_predictions
        result['test_cases']=[{'source':e['source'],'truth':e['case'] in positives,
                               'prediction':predict(e['features'],target,chosen)} for e in testing]
        report['targets'][target]=result
    report['source_sha256']={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),Path('analysis/sample_diagnostics.py')]}
    report['summary']={'experiments':len(experiments),'raw_records':sum(e.get('raw_records',0) for e in experiments),
                       'errors':sum('error' in e for e in experiments),'applicable_unique_experiments':len([e for e in experiments if e['case'] in {'I-02','I-03','M-01','M-08','M-04'} and 'error' not in e and e['truth_conditions_valid']]),'historical_status_counts':dict(Counter(e['historical_status'] for e in experiments))}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'summary':report['summary'],'targets':{k:{a:v for a,v in x.items() if a!='test_cases'} for k,x in report['targets'].items()}},ensure_ascii=False,indent=2))


if __name__=='__main__':
    main()
