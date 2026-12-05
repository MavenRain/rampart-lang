(module
  (import "env" "f" (func (param i64) (result i64)))
  (memory 1 1)
  (func (export "bad") (param i64) (result i64)
    local.get 0
    call 0))
