.text
.align	4
.globl	lv0ldr2_wrap_payload

lv0ldr2_wrap_payload:
ila	$4,0x23190
ila	$5,0x3e000

lqd	$6,0($4)
lqd	$7,16($4)
lqd	$8,32($4)
lqd	$9,48($4)

stqd $6,0($5)
stqd $7,16($5)
stqd $8,32($5)
stqd $9,48($5)

stop 0x36d5
