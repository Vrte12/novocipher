# Side-Channel Analysis

## Current Status

| Implementation | Constant-Time | Notes |
|---------------|--------------|-------|
| Python | No | Reference only |
| C | Designed for CT | Table lookups are full-table |
| Rust | Designed for CT | Uses subtle crate |

## Testing

```bash
cd tools/side_channel
python timing_test.py
```

For production, use dudect.
