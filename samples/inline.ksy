meta:
  id: inline_sample
  endian: be
seq:
  - id: flags
    type: b4
  - id: length
    type: b4
  - id: payload
    size: length
  - id: tail
    type: u1
    valid: 0xff
-prism: |
  require flag_ok: flags == 10
