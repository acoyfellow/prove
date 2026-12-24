# boot: a0 = computer id, a1 = seed. One tick = one step(), one ecall that prints the card, one wfi.
.section .text.start,"ax"
.globl _start
_start:
  la s0, state
  sw a0, 0(s0)
  sw a1, 4(s0)
1: mv a0, s0
  li a1, 6
  la a2, out
  li a3, 256
  call step
  mv a1, a0
  la a0, out
  li a7, 2
  ecall
  .word 0x10500073
  j 1b
.bss
.balign 16
.globl state
state: .space 32
.globl out
out: .space 256
