(class
  name: [(constant) (scope_resolution name: (constant))] @name) @definition.class

(module
  name: [(constant) (scope_resolution name: (constant))] @name) @definition.module

(method
  name: [(identifier) (constant)] @name) @definition.function

(singleton_method
  name: [(identifier) (constant)] @name) @definition.function

(call
  method: [(identifier) (constant)] @name) @reference.call
