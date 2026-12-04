// The precompiled header of run.py's PCH builds (/Yc pch.cpp, then /FIpch.h
// /Yupch.h for every other source): C++/WinRT's base and the
// Windows.Foundation projections, which every fixture includes, and the
// harness's check.h.
#pragma once

#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include "check.h"
