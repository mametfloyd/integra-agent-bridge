import tempfile
import unittest
from pathlib import Path
from performance_lab import summarize, run_case

class PerformanceTests(unittest.TestCase):
    def test_percentile(self):
        self.assertEqual(summarize(list(range(1,21))), {'medianMs':10.5,'p95Ms':19,'maxMs':20})
    def test_invalid_samples(self):
        for values in ([],[-1],[float('nan')],[float('inf')]):
            with self.assertRaises(ValueError): summarize(values)
    def test_bounds(self):
        for n in (0,257,True,'8'):
            with self.assertRaises(ValueError): run_case('.',n)
    def test_case(self):
        with tempfile.TemporaryDirectory() as d:
            r=run_case(d,4)
            self.assertEqual((r['jobs'],r['events']),(4,12))
            self.assertGreater(r['dbBytes'],0)
            self.assertEqual(list(Path(d).iterdir()),[])
            for k in ('job','status','verify','firstQuarterJob','lastQuarterJob'):
                self.assertLessEqual(r[k]['medianMs'],r[k]['p95Ms'])
                self.assertLessEqual(r[k]['p95Ms'],r[k]['maxMs'])
