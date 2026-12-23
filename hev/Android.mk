# The program for phones. Everything but its beginning is described by hev-socks5-tunnel itself.
include $(call my-dir)/src/Android.mk

include $(CLEAR_VARS)
LOCAL_MODULE := hev
LOCAL_SRC_FILES := $(HEV_SOCKS5_TUNNEL_SRC) ../main.c
LOCAL_C_INCLUDES := $(HEV_SOCKS5_TUNNEL_INCLUDES)
LOCAL_CFLAGS := -DFD_SET_DEFINED -DSOCKLEN_T_DEFINED -DENABLE_LIBRARY -fno-stack-clash-protection $(VERSION_CFLAGS)
ifeq ($(TARGET_ARCH_ABI),armeabi-v7a)
LOCAL_CFLAGS += -mfpu=neon
endif
LOCAL_STATIC_LIBRARIES := yaml lwip hev-task-system
LOCAL_LDFLAGS := $(HEV_SOCKS5_TUNNEL_LDFLAGS)
include $(BUILD_EXECUTABLE)
