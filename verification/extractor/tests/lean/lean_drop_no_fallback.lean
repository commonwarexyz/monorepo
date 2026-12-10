
/-- A drop at a type without a destructor instance. -/
example (x : Empty) : M Unit := core.marker.Destruct.drop_glue x
