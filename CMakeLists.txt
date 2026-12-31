cmake_minimum_required(VERSION 3.16)

project(OpenSpear LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Add future reconstructed source files individually to this list.
set(OPENSPEAR_SOURCES
    src/main.cpp
    src/function_0041e980.cpp
    src/function_00417660.cpp
    src/function_004174f0.cpp
    src/function_004174e0.cpp
    src/function_0041a060.cpp
    src/function_0041c040.cpp
    src/function_0041a610.cpp
    src/function_00424370.cpp
    src/function_00420a20.cpp
    src/function_00417490.cpp
    src/function_004173d0.cpp
)

add_executable(openspear ${OPENSPEAR_SOURCES})

target_compile_features(openspear PRIVATE cxx_std_17)

target_include_directories(openspear PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

if(MSVC)
    target_compile_options(openspear PRIVATE /W4)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(openspear PRIVATE -Wall -Wextra -Wpedantic)
endif()
