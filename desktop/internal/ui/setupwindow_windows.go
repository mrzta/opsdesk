package ui

import webwindow "wintray/internal/window"

// setupWindow is the page for a set-up or a question, over everything else in the app's window (desktop/window). What was typed
// on it comes with the answer.
type setupWindow struct {
	state         *appState
	press         func(int)
	view          setupView
	address, code string
}

func newSetupWindow(state *appState, press func(int)) *setupWindow {
	w := &setupWindow{state: state, press: press}
	showWindow(state)
	return w
}

func (w *setupWindow) show(v setupView) {
	w.view = v
	pushWindow(w.state)
}

func (w *setupWindow) toFront() { showWindow(w.state) }

// forget empties the code field: a code works once and a token is saved elsewhere.
func (w *setupWindow) forget() { w.code = "" }

var setupButtons = map[string]int{"main": btnMain, "second": btnSecond, "extra": btnExtra, "details": btnDetails, "leaks": btnLeaks, "kill": btnKill}

// answered takes a button of the page. One that was pressed for the question before is dropped.
func (w *setupWindow) answered(a webwindow.Action) {
	button, known := setupButtons[a.Button]
	off := button == btnMain && (w.view.Main == "" || w.view.MainOff) || button == btnSecond && (w.view.Second == "" || w.view.SecondOff)
	if !known || off || a.Question != w.view.Heading {
		return
	}
	if w.view.Fields {
		w.address, w.code = a.Address, a.Code
	}
	w.press(button)
}

// page is the view as the window gets it.
func (w *setupWindow) page() *webwindow.AskView {
	v := w.view
	p := &webwindow.AskView{Heading: v.Heading, Text: v.Text, Problem: v.Problem, Route: v.Route, Networks: v.Networks, Details: v.Details, Fields: v.Fields,
		Address: w.address, Main: v.Main, Second: v.Second, Extra: v.Extra, MainOff: v.MainOff, SecondOff: v.SecondOff, Careful: v.Default == btnSecond}
	for _, s := range v.Steps {
		p.Steps = append(p.Steps, webwindow.AskStep{Text: s.Text, State: s.State.Word(), Mark: s.State.Mark()})
	}
	for _, s := range v.Switches {
		p.Switches = append(p.Switches, webwindow.AskSwitch{Button: map[int]string{btnLeaks: "leaks", btnKill: "kill"}[s.ID], Text: s.Text, Note: s.Note, On: s.On})
	}
	return p
}
