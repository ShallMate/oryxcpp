cmake_minimum_required(VERSION 3.20)
project(oryxcpp VERSION 0.2.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(ORYX_BUILD_TESTS "Build oryxcpp test executables" ON)
option(ORYX_BUILD_EXAMPLES "Build oryxcpp example executables" ON)
option(ORYX_USE_MARCH_NATIVE "Compile with -march=native" ON)
set(ORYX_LIBOTE_PREFIX "" CACHE PATH "Optional prefix path to a prebuilt libOTe ecosystem install")

find_package(Threads REQUIRED)
find_package(OpenMP QUIET)

# Locate libOTe ecosystem (libOTe, cryptoTools, coproto, macoro, relic, bitpolymul)
set(_oryx_prefix_hints "")
if(ORYX_LIBOTE_PREFIX)
  list(APPEND _oryx_prefix_hints "${ORYX_LIBOTE_PREFIX}")
endif()
set(_default_sibling_libote "${CMAKE_CURRENT_SOURCE_DIR}/../pfrpsi/build/_deps/volepsi-src/out/install/linux")
if(EXISTS "${_default_sibling_libote}/lib/cmake/libOTe/libOTeConfig.cmake")
  list(APPEND _oryx_prefix_hints "${_default_sibling_libote}")
endif()

if(_oryx_prefix_hints)
  list(PREPEND CMAKE_PREFIX_PATH ${_oryx_prefix_hints})
endif()

find_package(libOTe CONFIG QUIET)

if(NOT libOTe_FOUND)
  message(STATUS "libOTe not found via find_package; fetching via FetchContent...")
  include(FetchContent)
  set(FETCH_AUTO ON CACHE BOOL "" FORCE)
  set(ENABLE_RELIC ON CACHE BOOL "" FORCE)
  set(ENABLE_SODIUM OFF CACHE BOOL "" FORCE)
  set(ENABLE_BOOST OFF CACHE BOOL "" FORCE)
  set(COPROTO_ENABLE_BOOST OFF CACHE BOOL "" FORCE)
  set(ENABLE_SILENT_VOLE ON CACHE BOOL "" FORCE)
  set(ENABLE_SILENTOT ON CACHE BOOL "" FORCE)
  set(ENABLE_SOFTSPOKEN_OT ON CACHE BOOL "" FORCE)
  set(ENABLE_BITPOLYMUL ON CACHE BOOL "" FORCE)
  set(ENABLE_SSE ON CACHE BOOL "" FORCE)
  set(ENABLE_AVX ON CACHE BOOL "" FORCE)
  set(ENABLE_MRR ON CACHE BOOL "" FORCE)
  set(ENABLE_IKNP ON CACHE BOOL "" FORCE)

  FetchContent_Declare(
    libOTe
    GIT_REPOSITORY https://github.com/osu-crypto/libOTe.git
    GIT_TAG        master
    GIT_SHALLOW    TRUE
  )
  FetchContent_MakeAvailable(libOTe)
endif()

add_library(oryxcpp STATIC
  src/fp256.cc
  src/relic_context.cc
  src/net_channel.cc
  src/spdz_mpc.cc
  src/ec_mpc.cc
  src/pairing_mpc.cc
  src/oryx_mpc.cc
  src/pii_mpc.cc
)
add_library(oryxcpp::oryxcpp ALIAS oryxcpp)

target_include_directories(oryxcpp
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(oryxcpp
  PUBLIC
    oc::libOTe
    oc::cryptoTools
    coproto::coproto
    macoro::macoro
    Threads::Threads
)

if(OpenMP_CXX_FOUND)
  target_link_libraries(oryxcpp PUBLIC OpenMP::OpenMP_CXX)
endif()

target_compile_options(oryxcpp PRIVATE
  -Wall
  -Wextra
  -Wno-unused-parameter
  $<$<CONFIG:Release>:-O3>
  $<$<AND:$<BOOL:${ORYX_USE_MARCH_NATIVE}>,$<CONFIG:Release>>:-march=native>
)

if(ORYX_BUILD_TESTS)
  enable_testing()

  set(_oryx_tests
    fp_mpc_test
    ec_mpc_test
    pairing_mpc_test
    oryx_mpc_test
  )

  foreach(_test_name IN LISTS _oryx_tests)
    add_executable(${_test_name} tests/${_test_name}.cc)
    target_link_libraries(${_test_name} PRIVATE oryxcpp::oryxcpp)
    target_compile_options(${_test_name} PRIVATE
      -Wall
      -Wextra
      $<$<CONFIG:Release>:-O3>
      $<$<AND:$<BOOL:${ORYX_USE_MARCH_NATIVE}>,$<CONFIG:Release>>:-march=native>
    )
    add_test(NAME ${_test_name} COMMAND ${_test_name})
  endforeach()
endif()

if(ORYX_BUILD_EXAMPLES)
  add_executable(pii_demo examples/main.cc)
  target_link_libraries(pii_demo PRIVATE oryxcpp::oryxcpp)
  target_compile_options(pii_demo PRIVATE
    -Wall
    -Wextra
    $<$<CONFIG:Release>:-O3>
    $<$<AND:$<BOOL:${ORYX_USE_MARCH_NATIVE}>,$<CONFIG:Release>>:-march=native>
  )
  if(ORYX_BUILD_TESTS)
    add_test(NAME pii_demo COMMAND pii_demo)
  endif()
endif()

include(GNUInstallDirs)
install(TARGETS oryxcpp
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
