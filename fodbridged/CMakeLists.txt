cmake_minimum_required(VERSION 3.20)
project(fodbridged LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(fod_logic STATIC
    src/fod_logic.cpp
)
target_include_directories(fod_logic PUBLIC src)

add_executable(fodbridged
    src/main.cpp
    src/hwbinder_client.cpp
    src/sysfs_io.cpp
)
target_link_libraries(fodbridged PRIVATE fod_logic)
target_compile_options(fodbridged PRIVATE -Wall -Wextra -Werror -O2)

if(ANDROID)
    target_link_options(fodbridged PRIVATE -static-libstdc++)
endif()

enable_testing()
add_executable(test_fod_logic tests/test_fod_logic.cpp)
target_link_libraries(test_fod_logic PRIVATE fod_logic)
target_compile_options(test_fod_logic PRIVATE -Wall -Wextra -Werror -O2)
add_test(NAME test_fod_logic COMMAND test_fod_logic)
