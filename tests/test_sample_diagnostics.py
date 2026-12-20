import unittest
from analysis.sample_diagnostics import features,predict
from evaluate_io_memory_samples import metrics
P={'io_slow_count':200,'rss_mib':512,'sustain_s':60}


class SampleRulesTest(unittest.TestCase):
    def test_io_filters_small_background_and_requires_slow_evidence(self):
        d={'io':[{'requests':9999,'slow_over_50ms':500}],'memory':[], 'oom_count':0,'loss_observed':False}
        self.assertFalse(predict(d,'IO_JITTER',P))
        d['io'][0]['requests']=10000
        self.assertTrue(predict(d,'IO_JITTER',P))
        d['io'][0]['slow_over_50ms']=199
        self.assertFalse(predict(d,'IO_JITTER',P))
        d['loss_observed']=True
        self.assertIsNone(predict(d,'IO_JITTER',P))

    def test_short_burst_not_memory_pressure(self):
        d={'io':[],'oom_count':0,'loss_observed':False,
           'memory':[(0,0,0),(10*10**9,2**30,2**30),(20*10**9,0,0)]}
        self.assertFalse(predict(d,'MEM_PRESSURE',P))
        d['memory']=[(0,0,0),(10*10**9,2**30,2**30),(70*10**9,2**30,2**30)]
        self.assertTrue(predict(d,'MEM_PRESSURE',P))
        d['memory']=[(0,2**30,0),(70*10**9,2**30,0)]
        self.assertFalse(predict(d,'MEM_PRESSURE',P))

    def test_counter_reset_does_not_create_percentile(self):
        rows=[{'event_type':'io_latency_histogram','data':{'device':'8:0','total_completed':n,
                'bucket_counts':c,'upper_bounds_ns':[30000000,50000000,100000000,200000000,400000000,0]}}
               for n,c in [(100,[0,0,50,0,0,0]),(10,[0,0,1,0,0,0])]]
        d=features(rows)
        self.assertIsNone(predict(d,'IO_JITTER',P))

    def test_oom_uses_victim_not_memory_usage(self):
        d=features([{'event_type':'oom','data':{'victim_pid':12}}])
        d['loss_observed']=True
        self.assertTrue(predict(d,'OOM_KILL',P))
        self.assertIsNone(predict(features([]),'OOM_KILL',P))

    def test_confusion_matrix_keeps_abstention(self):
        m=metrics([(True,True),(False,True),(True,False),(False,False),(True,None)])
        self.assertEqual((m['TP'],m['FP'],m['FN'],m['TN'],m['abstained']),(1,1,1,1,1))
        self.assertEqual(m['accuracy'],.5)
        self.assertEqual(m['conservative_accuracy_including_abstentions'],.4)
        self.assertEqual(m['coverage'],.8)
        self.assertIsNone(metrics([(False,False)])['precision'])


if __name__=='__main__':unittest.main()
