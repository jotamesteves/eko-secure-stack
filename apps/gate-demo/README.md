# gate-demo

Imagen **vulnerable a propósito** (base Debian 10, sin soporte). Sirve solo para demostrar que el gate de Trivy hace fallar el pipeline.

Se construye únicamente al correr `ci` a mano desde *Actions → ci → Run workflow* con `gate_demo` tildado. Nunca se publica en ningún registry.
