# Exposure / Disclosure Data Flow

```
live hosts + urls (wayback/gau/all) + js/files + linkfinder
        │
        ▼
build_exposure_feed.py  →  urls/sensitive_files.txt, urls/juicy.txt, live/cloud_buckets.txt
        │
        ├──────────────────┬────────────────────┬─────────────────┐
        ▼                  ▼                    ▼                 ▼
archive_sensitive    derived_disclosure    priority_probe    cloud_exposure
(probes feed URLs)   (misconfig×hosts,     (priority URLs)   (buckets+GET)
                     sourceMappingURL,
                     .map, backups)
        │                  │                    │                 │
        └────────────┬─────┴────────────────────┴────────┬────────┘
                     ▼                                   ▼
              classify_info_disclosure_body      cloud dispositions
              (CONTENT_SUPPORTED | SPA | …)     (clue | listing)
                     │
                     ▼
        exposure_desk + disclosure_desk + EASY_WINS
                     │
                     ▼
              Hunter / operator review (never auto-CONFIRMED)
```

Benchmark: `python3 scripts/benchmark_exposure_matchers.py`
