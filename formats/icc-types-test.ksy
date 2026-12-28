meta:
  id: icc_primitive_cases
  endian: be
  imports:
    - /ksy/image/icc_4
seq:
  - id: response
    type: icc_4::response_16_number
  - id: fixed
    type: icc_4::u_1_fixed_15_number
  - id: fixed_8
    type: icc_4::u_8_fixed_8_number
  - id: flag
    type: icc_4::tag_table::tag_definition::data_type
  - id: values_fixed
    type: icc_4::tag_table::tag_definition::u_16_fixed_16_array_type
    size: 8
  - id: values16
    type: icc_4::tag_table::tag_definition::u_int_16_array_type
    size: 6
  - id: values32
    type: icc_4::tag_table::tag_definition::u_int_32_array_type
    size: 8
  - id: values64
    type: icc_4::tag_table::tag_definition::u_int_64_array_type
    size: 12
  - id: values8
    type: icc_4::tag_table::tag_definition::u_int_8_array_type
    size: 5
