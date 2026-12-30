get_filename_component(pem_dir "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
get_filename_component(pem_component "${pem_dir}" NAME)
idf_component_register(SRCS "main.cpp" PRIV_INCLUDE_DIRS "${pem_dir}" "../.." PRIV_REQUIRES ${pem_component})
target_compile_options(${COMPONENT_LIB} PRIVATE -std=c++17 -fno-rtti)
