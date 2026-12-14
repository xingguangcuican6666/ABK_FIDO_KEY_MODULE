obj-$(CONFIG_ABK_FIDO_KEY) += abk_fido_key.o

abk_fido_key-y := core.o

# The selected Root implementation provides the control API in its own include tree.
ifeq ($(CONFIG_KSU),y)
ifneq ($(KSU_ABK_CONTROL),0)
ifneq ($(wildcard $(srctree)/drivers/kernelsu/include/linux/abk_control.h),)
ccflags-y += -I$(srctree)/drivers/kernelsu/include -DABK_FIDO_NYASU_CONTROL
endif
endif
endif
