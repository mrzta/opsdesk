package ui

import (
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	webwindow "wintray/internal/window"
)

// box is a short message or question over the page of the app's window. Whoever asks waits for the answer here, while the rest
// of the app goes on, as with Windows' own box. That one is only there when the app has no window: before it runs, and in the
// installer.
type box struct {
	view   webwindow.BoxView
	answer chan bool
}

// inWindow is the running app, once it can show a box in its window.
var inWindow *appState

var boxCount int

// tellBox says something. It goes with OK.
func tellBox(text, title string) { showBox(text, title, "", "OK", false) }

// askBox asks something. careful: the safe answer is the one that Enter gives.
func askBox(text, title, yes, no string, careful bool) bool {
	return showBox(text, title, yes, no, careful)
}

func showBox(text, title, yes, no string, careful bool) bool {
	// "What happens?" and then the rest: the first line is the better title.
	if first, rest, more := strings.Cut(text, "\n\n"); more && len(first) < 80 {
		title, text = first, rest
	}
	state := inWindow
	if state != nil {
		showWindow(state)
	}
	if state == nil || state.win == nil {
		return windowsBox(text, title, yes != "", careful)
	}
	modal.Add(1)
	defer modal.Add(-1)
	boxCount++
	b := &box{view: webwindow.BoxView{ID: strconv.Itoa(boxCount), Title: title, Text: text, Yes: yes, No: no, Careful: careful}, answer: make(chan bool, 1)}
	state.boxes = append(state.boxes, b)
	pushWindow(state)
	for {
		select {
		case yes := <-b.answer:
			return yes
		default:
		}
		var msg winMsg
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0); int32(r) <= 0 { // the app ends
			postQuit.Call(msg.WParam)
			return false
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// boxOpen is the one that is shown: the newest.
func (state *appState) boxOpen() *box {
	if len(state.boxes) == 0 {
		return nil
	}
	return state.boxes[len(state.boxes)-1]
}

// boxAnswered takes the answer to this box. The wait above ends with the next message, which is this one's.
func (state *appState) boxAnswered(id string, yes bool) {
	if b := state.boxOpen(); b != nil && b.view.ID == id {
		state.boxes = state.boxes[:len(state.boxes)-1]
		b.answer <- yes && b.view.Yes != ""
	}
}

// boxesClosed: the window is gone, which is a no.
func (state *appState) boxesClosed() {
	for _, b := range state.boxes {
		b.answer <- false
	}
	state.boxes = nil
}

func windowsBox(text, title string, question, careful bool) bool {
	flags := uintptr(MB_OK | MB_ICONWARNING)
	if question {
		flags = MB_YESNO | MB_ICONWARNING
		if careful {
			flags |= MB_DEFBUTTON2
		}
	}
	return messageBoxText(text, title, flags) == IDYES
}

// messageBoxText is Windows' own box.
func messageBoxText(text, title string, flags uintptr) uintptr {
	modal.Add(1)
	defer modal.Add(-1)
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	r, _, _ := messageBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags|MB_SETFOREGROUND)
	runtime.KeepAlive(t)
	runtime.KeepAlive(c)
	return r
}
