# Reed-Solomon codec, proved in Lean

Laws about the public coders of both rates with the `Scalar` engine, and about a model on shards of
one field element; see the [guide](../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the laws.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/codec.rs`](environment/codec.rs): runs the public encoders and decoders on shards of bytes.
- [`environment/harness.rs`](environment/harness.rs): copies and places elements for the laws.
- [`environment/model.rs`](environment/model.rs): declares the files of `environment/model/`.
- [`environment/model/reference.rs`](environment/model/reference.rs): the field and the codeword polynomials, defined without tables.
- [`environment/model/schedule.rs`](environment/model/schedule.rs): the model of the encoders and decoders.
- [`environment/model/transform.rs`](environment/model/transform.rs): the model of the FFT, the IFFT and the lawful derivative.
- [`environment/model/fwht.rs`](environment/model/fwht.rs): the model of the Walsh convolution.
- [`environment/model/tables.rs`](environment/model/tables.rs): the model of the table generators and chunk multiplication.
- [`environment/model/rate.rs`](environment/model/rate.rs): the work buffer of the model.
- [`environment/model/elements.rs`](environment/model/elements.rs): shards of one field element.
- [`fuzz.rs`](fuzz.rs): runs the laws under a fuzzer.
- [`tests.rs`](tests.rs): runs the laws and compares the model with production.
